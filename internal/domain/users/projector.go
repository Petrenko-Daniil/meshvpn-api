package users

import (
	"bytes"
	"cmp"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"time"

	"meshvpn.local/admin-api/internal/domain"
	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/core/cbor"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
)

// ErrStaleProjection indicates an incoming projection does not cover the
// previously persisted projection watermark or would revert a revoked row back
// to active.
var ErrStaleProjection = fmt.Errorf("users: stale projection rejected: %w", domain.ErrConflict)

// OutcomeKind describes an entity's evaluated state in the oplog projection.
type OutcomeKind uint8

const (
	// OutcomeAbsent means no valid oplog ops affect the entity.
	OutcomeAbsent OutcomeKind = iota
	// OutcomeActive means the entity has at least one visible field in oplog.State.Entities.
	OutcomeActive
	// OutcomeRevoked means the entity is permanently revoked (oplog.State.Revoked)
	// or tombstoned with no surviving Put fields.
	OutcomeRevoked
)

// EntityOutcome summarizes the evaluated state and winning op identity of a
// single user or device entity.
type EntityOutcome struct {
	Kind      OutcomeKind
	Permanent bool
	OpHash    string
	OpTime    uint64
	Winners   map[string]struct{} // op_hash hexes that won at least one visible field
}

// Projection holds the deterministic user and device read-model projection
// evaluated purely from a controlplane.OplogSnapshot using core/oplog.Evaluator.
type Projection struct {
	NetworkID        string
	ChainHead        string
	OpsDigest        string
	MaxHLC           uint64
	Watermark        controlplane.ProjectionWatermark
	Users            []User
	RevokedUsers     []User
	Devices          []Device
	RevokedDevices   []Device
	RevokedUserIDs   []string
	RevokedDeviceIDs []string

	userOutcomes   map[string]EntityOutcome
	deviceOutcomes map[string]EntityOutcome
	usersByID      map[string]User
	devicesByID    map[string]Device
	validOps       map[string]struct{}
}

// ProjectReport summarizes a single projection run across one or more networks.
type ProjectReport struct {
	Networks  int
	Projected int
	Failed    int
	Errors    []error
}

// UserOutcome returns the evaluated outcome for userID.
func (p *Projection) UserOutcome(userID string) (EntityOutcome, bool) {
	if p == nil {
		return EntityOutcome{}, false
	}
	o, ok := p.userOutcomes[userID]
	return o, ok
}

// DeviceOutcome returns the evaluated outcome for deviceID.
func (p *Projection) DeviceOutcome(deviceID string) (EntityOutcome, bool) {
	if p == nil {
		return EntityOutcome{}, false
	}
	o, ok := p.deviceOutcomes[deviceID]
	return o, ok
}

// ActiveUser returns the projected active user for userID if visible.
func (p *Projection) ActiveUser(userID string) (User, bool) {
	if p == nil {
		return User{}, false
	}
	u, ok := p.usersByID[userID]
	return u, ok
}

// ActiveDevice returns the projected active device for deviceID if visible.
func (p *Projection) ActiveDevice(deviceID string) (Device, bool) {
	if p == nil {
		return Device{}, false
	}
	d, ok := p.devicesByID[deviceID]
	return d, ok
}

// HasValidOp reports whether opHashHex is present and valid in the evaluated oplog.
func (p *Projection) HasValidOp(opHashHex string) bool {
	if p == nil || opHashHex == "" {
		return false
	}
	_, ok := p.validOps[opHashHex]
	return ok
}

// UserOpWon reports whether opHashHex won at least one visible field on an active user.
func (p *Projection) UserOpWon(userID, opHashHex string) bool {
	o, ok := p.UserOutcome(userID)
	if !ok || o.Kind != OutcomeActive {
		return false
	}
	_, won := o.Winners[opHashHex]
	return won
}

// DeviceOpWon reports whether opHashHex won at least one visible field on an active device.
func (p *Projection) DeviceOpWon(deviceID, opHashHex string) bool {
	o, ok := p.DeviceOutcome(deviceID)
	if !ok || o.Kind != OutcomeActive {
		return false
	}
	_, won := o.Winners[opHashHex]
	return won
}

type opOrderKey struct {
	time uint64
	key  []byte
	inc  uint64
	hash oplog.Hash
}

func compareOrderKeys(a, b opOrderKey) int {
	if a.time != b.time {
		return cmp.Compare(a.time, b.time)
	}
	if c := bytes.Compare(a.key, b.key); c != 0 {
		return c
	}
	if a.inc != b.inc {
		return cmp.Compare(a.inc, b.inc)
	}
	return bytes.Compare(a.hash[:], b.hash[:])
}

type scannedOp struct {
	op   *oplog.Op
	hash oplog.Hash
	ord  opOrderKey
}

type entityHistory struct {
	bestTomb   *scannedOp
	bestRevoke *scannedOp
	puts       []scannedOp
	createOp   *scannedOp
}

// EvaluateProjection runs core/oplog.NewEvaluator over snap at now and builds
// a deterministic Projection matching LWW, tombstone, and monotone revoke rules.
func EvaluateProjection(snap *controlplane.OplogSnapshot, now time.Time) (*Projection, error) {
	if snap == nil || snap.Chain == nil || snap.Set == nil {
		return nil, fmt.Errorf("users: empty oplog snapshot")
	}

	wm, err := controlplane.ComputeWatermark(snap.NetworkID, snap.ChainHead, snap.Set)
	if err != nil {
		return nil, fmt.Errorf("users: compute projection watermark: %w", err)
	}
	if err := controlplane.VerifyWatermarkMatchesSummary(wm, snap.OpCount, snap.OpsDigest, snap.Authors); err != nil {
		return nil, fmt.Errorf("users: snapshot digest mismatch: %w", err)
	}

	nowMs := max(now.UTC().UnixMilli(), int64(1))
	nowHLC := hlc.New(nowMs, 0)
	ev := oplog.NewEvaluator(snap.Chain, snap.Set, nowHLC)
	ost := ev.State()

	proj := &Projection{
		NetworkID:      hex.EncodeToString(snap.NetworkID[:]),
		ChainHead:      hex.EncodeToString(snap.ChainHead[:]),
		OpsDigest:      hex.EncodeToString(wm.OpsDigest),
		Watermark:      wm,
		userOutcomes:   make(map[string]EntityOutcome),
		deviceOutcomes: make(map[string]EntityOutcome),
		usersByID:      make(map[string]User),
		devicesByID:    make(map[string]Device),
		validOps:       make(map[string]struct{}),
	}

	histories := make(map[oplog.EntityKey]*entityHistory)
	ordByHash := make(map[oplog.Hash]opOrderKey)

	for _, h := range snap.Set.Hashes() {
		if !ev.Valid(h) {
			continue
		}
		copies, ok := snap.Set.Copies(h)
		if !ok || len(copies) == 0 {
			continue
		}
		op, err := oplog.Decode(copies[0])
		if err != nil {
			continue
		}
		if op.Time > proj.MaxHLC {
			proj.MaxHLC = op.Time
		}
		hHex := hex.EncodeToString(h[:])
		proj.validOps[hHex] = struct{}{}

		ord := opOrderKey{
			time: op.Time,
			key:  bytes.Clone(op.Author.Key),
			inc:  op.Author.Incarnation,
			hash: h,
		}
		ordByHash[h] = ord

		ek := oplog.EntityKey{Type: op.Body.Entity.Type, ID: string(op.Body.Entity.ID)}
		if ek.Type != oplog.EntityUser && ek.Type != oplog.EntityDevice {
			continue
		}
		hist := histories[ek]
		if hist == nil {
			hist = &entityHistory{}
			histories[ek] = hist
		}
		so := scannedOp{op: op, hash: h, ord: ord}
		switch op.Body.Action {
		case oplog.ActionRevoke:
			if hist.bestRevoke == nil || compareOrderKeys(hist.bestRevoke.ord, ord) < 0 {
				cp := so
				hist.bestRevoke = &cp
			}
		case oplog.ActionTombstone:
			if hist.bestTomb == nil || compareOrderKeys(hist.bestTomb.ord, ord) < 0 {
				cp := so
				hist.bestTomb = &cp
			}
		case oplog.ActionPut:
			hist.puts = append(hist.puts, so)
			if isCreatorPutOp(op) {
				if hist.createOp == nil || compareOrderKeys(ord, hist.createOp.ord) < 0 {
					cp := so
					hist.createOp = &cp
				}
			}
		}
	}

	// Sort each entity's valid Put history in ascending LWW order so fallback
	// metadata for revoked/tombstoned rows is deterministic.
	for _, hist := range histories {
		slices.SortFunc(hist.puts, func(a, b scannedOp) int {
			return compareOrderKeys(a.ord, b.ord)
		})
	}

	// Collect every user and device key referenced by evaluator output or history.
	keySet := make(map[oplog.EntityKey]struct{}, len(ost.Entities)+len(ost.Revoked)+len(histories))
	for ek := range ost.Entities {
		if ek.Type == oplog.EntityUser || ek.Type == oplog.EntityDevice {
			keySet[ek] = struct{}{}
		}
	}
	for ek := range ost.Revoked {
		if ek.Type == oplog.EntityUser || ek.Type == oplog.EntityDevice {
			keySet[ek] = struct{}{}
		}
	}
	for ek := range histories {
		keySet[ek] = struct{}{}
	}

	keys := make([]oplog.EntityKey, 0, len(keySet))
	for ek := range keySet {
		keys = append(keys, ek)
	}
	slices.SortFunc(keys, func(a, b oplog.EntityKey) int {
		if a.Type != b.Type {
			return cmp.Compare(a.Type, b.Type)
		}
		return cmp.Compare(a.ID, b.ID)
	})

	for _, ek := range keys {
		idHex := hex.EncodeToString([]byte(ek.ID))
		hist := histories[ek]
		fields, visible := ost.Entities[ek]
		permRevoked := ost.Revoked[ek]

		switch ek.Type {
		case oplog.EntityUser:
			if visible && !permRevoked {
				u, outcome, err := buildActiveUser(idHex, fields, ost.Winners[ek], hist, ordByHash)
				if err != nil {
					return nil, fmt.Errorf("users: project user %s: %w", idHex, err)
				}
				proj.Users = append(proj.Users, u)
				proj.usersByID[idHex] = u
				proj.userOutcomes[idHex] = outcome
				continue
			}
			if permRevoked || (hist != nil && hist.bestTomb != nil) {
				u, outcome := buildRevokedUser(idHex, permRevoked, hist)
				proj.RevokedUsers = append(proj.RevokedUsers, u)
				proj.RevokedUserIDs = append(proj.RevokedUserIDs, idHex)
				proj.userOutcomes[idHex] = outcome
			}

		case oplog.EntityDevice:
			if visible && !permRevoked {
				d, outcome, insertable, err := buildActiveDevice(idHex, fields, ost.Winners[ek], hist, ordByHash)
				if err != nil {
					return nil, fmt.Errorf("users: project device %s: %w", idHex, err)
				}
				proj.deviceOutcomes[idHex] = outcome
				if insertable {
					proj.Devices = append(proj.Devices, d)
					proj.devicesByID[idHex] = d
				}
				continue
			}
			if permRevoked || (hist != nil && hist.bestTomb != nil) {
				d, outcome, insertable := buildRevokedDevice(idHex, permRevoked, hist)
				proj.RevokedDeviceIDs = append(proj.RevokedDeviceIDs, idHex)
				proj.deviceOutcomes[idHex] = outcome
				if insertable {
					proj.RevokedDevices = append(proj.RevokedDevices, d)
				}
			}
		}
	}

	// Populate active device counts for projected active users.
	activeDeviceCounts := make(map[string]int, len(proj.Devices))
	for _, d := range proj.Devices {
		if !d.Revoked {
			activeDeviceCounts[d.UserID]++
		}
	}
	for i := range proj.Users {
		cnt := activeDeviceCounts[proj.Users[i].ID]
		proj.Users[i].DeviceCount = cnt
		if u, ok := proj.usersByID[proj.Users[i].ID]; ok {
			u.DeviceCount = cnt
			proj.usersByID[proj.Users[i].ID] = u
		}
	}

	return proj, nil
}

func isCreatorPutOp(op *oplog.Op) bool {
	if op == nil || op.Body.Action != oplog.ActionPut {
		return false
	}
	var label string
	var ckField, nonceField uint64
	switch op.Body.Entity.Type {
	case oplog.EntityUser:
		label, ckField, nonceField = oplog.LabelUserID, oplog.UserCreatorKey, oplog.UserIDNonce
	case oplog.EntityDevice:
		label, ckField, nonceField = oplog.LabelDeviceID, oplog.DeviceCreatorKey, oplog.DeviceIDNonce
	default:
		return false
	}
	rawCK, hasCK := op.Body.Fields[ckField]
	rawN, hasN := op.Body.Fields[nonceField]
	if !hasCK || !hasN {
		return false
	}
	var ck, nonce []byte
	if err := cbor.Unmarshal(rawCK, &ck); err != nil || len(ck) != 32 {
		return false
	}
	if err := cbor.Unmarshal(rawN, &nonce); err != nil || len(nonce) != idNonceLen {
		return false
	}
	return bytes.Equal(op.Body.Entity.ID, oplog.CreatorID(label, ck, nonce))
}

func winningMeta(winners map[uint64]oplog.FieldWinner, ordByHash map[oplog.Hash]opOrderKey) (maxOrd opOrderKey, winHashes map[string]struct{}) {
	winHashes = make(map[string]struct{}, len(winners))
	first := true
	for _, fw := range winners {
		hHex := hex.EncodeToString(fw.OpHash[:])
		winHashes[hHex] = struct{}{}
		ord, ok := ordByHash[fw.OpHash]
		if !ok {
			ord = opOrderKey{
				time: fw.Time,
				key:  fw.Author,
				hash: fw.OpHash,
			}
		}
		if first || compareOrderKeys(maxOrd, ord) < 0 {
			maxOrd = ord
			first = false
		}
	}
	return maxOrd, winHashes
}

func updatedAtFromHLC(opTime uint64) int64 {
	if opTime == 0 {
		return 0
	}
	phys := hlc.FromUint64(opTime).Physical()
	if phys < 0 {
		return 0
	}
	return phys
}

func buildActiveUser(
	idHex string,
	fields map[uint64]cbor.RawMessage,
	winners map[uint64]oplog.FieldWinner,
	hist *entityHistory,
	ordByHash map[oplog.Hash]opOrderKey,
) (User, EntityOutcome, error) {
	u := User{
		ID:     idHex,
		Status: UserStatusActive,
		Groups: []string{},
		Tags:   []string{},
	}
	if err := decodeUserFields(&u, fields); err != nil {
		return User{}, EntityOutcome{}, err
	}
	// Grace matches core/compile.MetaFromOplog: comes from the winning cred_gen op.
	if fw, ok := winners[oplog.UserCredGen]; ok {
		u.CredGraceSec = decodeOptionalGrace(fw.Fields, oplog.UserCredGrace)
	}
	if hist != nil && hist.createOp != nil {
		u.CreateOpHash = hex.EncodeToString(hist.createOp.hash[:])
		// Keep creator_key/id_nonce paired when omitted on partial post-tombstone Puts.
		if u.CreatorKey == "" && u.IDNonce == "" {
			if ck, nonce, ok := decodeCreatorPair(hist.createOp.op.Body.Fields, oplog.UserCreatorKey, oplog.UserIDNonce); ok {
				u.CreatorKey = ck
				u.IDNonce = nonce
			}
		}
	}
	maxOrd, winHashes := winningMeta(winners, ordByHash)
	u.OpHash = hex.EncodeToString(maxOrd.hash[:])
	u.OpTime = maxOrd.time
	u.UpdatedAt = updatedAtFromHLC(maxOrd.time)

	outcome := EntityOutcome{
		Kind:    OutcomeActive,
		OpHash:  u.OpHash,
		OpTime:  u.OpTime,
		Winners: winHashes,
	}
	return u, outcome, nil
}

func buildRevokedUser(idHex string, permanent bool, hist *entityHistory) (User, EntityOutcome) {
	u := User{
		ID:      idHex,
		Status:  UserStatusActive,
		Groups:  []string{},
		Tags:    []string{},
		Revoked: true,
	}
	var winOp *scannedOp
	if permanent && hist != nil && hist.bestRevoke != nil {
		winOp = hist.bestRevoke
	} else if hist != nil && hist.bestTomb != nil {
		winOp = hist.bestTomb
	}
	if hist != nil {
		for _, so := range hist.puts {
			if winOp != nil && compareOrderKeys(so.ord, winOp.ord) > 0 {
				continue
			}
			_ = decodeUserFields(&u, so.op.Body.Fields)
			if _, hasGen := so.op.Body.Fields[oplog.UserCredGen]; hasGen {
				u.CredGraceSec = decodeOptionalGrace(so.op.Body.Fields, oplog.UserCredGrace)
			}
		}
		if hist.createOp != nil {
			u.CreateOpHash = hex.EncodeToString(hist.createOp.hash[:])
		}
	}
	var opHashHex string
	var opTime uint64
	if winOp != nil {
		opHashHex = hex.EncodeToString(winOp.hash[:])
		opTime = winOp.ord.time
	}
	u.OpHash = opHashHex
	u.OpTime = opTime
	u.UpdatedAt = updatedAtFromHLC(opTime)
	return u, EntityOutcome{
		Kind:      OutcomeRevoked,
		Permanent: permanent,
		OpHash:    opHashHex,
		OpTime:    opTime,
	}
}

func decodeUserFields(u *User, fields map[uint64]cbor.RawMessage) error {
	if raw, ok := fields[oplog.UserDisplayName]; ok {
		var name string
		if err := cbor.Unmarshal(raw, &name); err != nil {
			return fmt.Errorf("display_name: %w", err)
		}
		if len(name) > maxNameBytes {
			name = name[:maxNameBytes]
		}
		u.DisplayName = name
	}
	if raw, ok := fields[oplog.UserStatus]; ok {
		var code uint64
		if err := cbor.Unmarshal(raw, &code); err != nil {
			return fmt.Errorf("status: %w", err)
		}
		switch code {
		case controlplane.UserStatusActive:
			u.Status = UserStatusActive
		case controlplane.UserStatusSuspended:
			u.Status = UserStatusSuspended
		}
	}
	if raw, ok := fields[oplog.UserCredGen]; ok {
		var cg uint64
		if err := cbor.Unmarshal(raw, &cg); err != nil {
			return fmt.Errorf("cred_gen: %w", err)
		}
		u.CredGen = cg
	}
	if raw, ok := fields[oplog.UserGroups]; ok {
		var gs [][]byte
		if err := cbor.Unmarshal(raw, &gs); err != nil {
			return fmt.Errorf("groups: %w", err)
		}
		out := make([]string, len(gs))
		for i, g := range gs {
			out[i] = hex.EncodeToString(g)
		}
		u.Groups = out
	}
	if raw, ok := fields[oplog.UserTags]; ok {
		var tags []string
		if err := cbor.Unmarshal(raw, &tags); err != nil {
			return fmt.Errorf("tags: %w", err)
		}
		if tags == nil {
			tags = []string{}
		}
		u.Tags = tags
	}
	if ck, nonce, ok := decodeCreatorPair(fields, oplog.UserCreatorKey, oplog.UserIDNonce); ok {
		u.CreatorKey = ck
		u.IDNonce = nonce
	}
	return nil
}

func buildActiveDevice(
	idHex string,
	fields map[uint64]cbor.RawMessage,
	winners map[uint64]oplog.FieldWinner,
	hist *entityHistory,
	ordByHash map[oplog.Hash]opOrderKey,
) (Device, EntityOutcome, bool, error) {
	d := Device{ID: idHex}
	if err := decodeDeviceFields(&d, fields); err != nil {
		return Device{}, EntityOutcome{}, false, err
	}
	// Grace matches core/compile.MetaFromOplog: comes from the winning slot_gen op.
	if fw, ok := winners[oplog.DeviceSlotGen]; ok {
		d.SlotGraceSec = decodeOptionalGrace(fw.Fields, oplog.DeviceSlotGrace)
	}
	if hist != nil && hist.createOp != nil && d.CreatorKey == "" && d.IDNonce == "" {
		if ck, nonce, ok := decodeCreatorPair(hist.createOp.op.Body.Fields, oplog.DeviceCreatorKey, oplog.DeviceIDNonce); ok {
			d.CreatorKey = ck
			d.IDNonce = nonce
		}
	}
	maxOrd, winHashes := winningMeta(winners, ordByHash)
	d.OpHash = hex.EncodeToString(maxOrd.hash[:])
	d.OpTime = maxOrd.time
	d.UpdatedAt = updatedAtFromHLC(maxOrd.time)

	outcome := EntityOutcome{
		Kind:    OutcomeActive,
		OpHash:  d.OpHash,
		OpTime:  d.OpTime,
		Winners: winHashes,
	}
	return d, outcome, deviceRowInsertable(d), nil
}

func buildRevokedDevice(idHex string, permanent bool, hist *entityHistory) (Device, EntityOutcome, bool) {
	d := Device{
		ID:      idHex,
		Revoked: true,
	}
	var winOp *scannedOp
	if permanent && hist != nil && hist.bestRevoke != nil {
		winOp = hist.bestRevoke
	} else if hist != nil && hist.bestTomb != nil {
		winOp = hist.bestTomb
	}
	if hist != nil {
		for _, so := range hist.puts {
			if winOp != nil && compareOrderKeys(so.ord, winOp.ord) > 0 {
				continue
			}
			_ = decodeDeviceFields(&d, so.op.Body.Fields)
			if _, hasGen := so.op.Body.Fields[oplog.DeviceSlotGen]; hasGen {
				d.SlotGraceSec = decodeOptionalGrace(so.op.Body.Fields, oplog.DeviceSlotGrace)
			}
		}
	}
	var opHashHex string
	var opTime uint64
	if winOp != nil {
		opHashHex = hex.EncodeToString(winOp.hash[:])
		opTime = winOp.ord.time
	}
	d.OpHash = opHashHex
	d.OpTime = opTime
	d.UpdatedAt = updatedAtFromHLC(opTime)
	return d, EntityOutcome{
		Kind:      OutcomeRevoked,
		Permanent: permanent,
		OpHash:    opHashHex,
		OpTime:    opTime,
	}, deviceRowInsertable(d)
}

func decodeDeviceFields(d *Device, fields map[uint64]cbor.RawMessage) error {
	if raw, ok := fields[oplog.DeviceUser]; ok {
		var uid []byte
		if err := cbor.Unmarshal(raw, &uid); err != nil {
			return fmt.Errorf("user: %w", err)
		}
		d.UserID = hex.EncodeToString(uid)
	}
	if raw, ok := fields[oplog.DeviceKind]; ok {
		var code uint64
		if err := cbor.Unmarshal(raw, &code); err != nil {
			return fmt.Errorf("kind: %w", err)
		}
		switch code {
		case controlplane.DeviceKindAndroid:
			d.Kind = DeviceKindAndroid
		case controlplane.DeviceKindWindows:
			d.Kind = DeviceKindWindows
		case controlplane.DeviceKindLinux:
			d.Kind = DeviceKindLinux
		case controlplane.DeviceKindOpenWrt:
			d.Kind = DeviceKindOpenWrt
		}
	}
	if raw, ok := fields[oplog.DeviceLabel]; ok {
		var label string
		if err := cbor.Unmarshal(raw, &label); err != nil {
			return fmt.Errorf("label: %w", err)
		}
		if len(label) > maxNameBytes {
			label = label[:maxNameBytes]
		}
		d.Label = label
	}
	if raw, ok := fields[oplog.DeviceBoxKey]; ok {
		var bk []byte
		if err := cbor.Unmarshal(raw, &bk); err != nil {
			return fmt.Errorf("box_key: %w", err)
		}
		if len(bk) == boxKeyLen {
			s := hex.EncodeToString(bk)
			d.BoxKey = &s
		} else {
			d.BoxKey = nil
		}
	}
	if raw, ok := fields[oplog.DeviceSlot]; ok {
		var slot uint64
		if err := cbor.Unmarshal(raw, &slot); err != nil {
			return fmt.Errorf("slot: %w", err)
		}
		d.Slot = slot
	}
	if raw, ok := fields[oplog.DeviceSlotGen]; ok {
		var sg uint64
		if err := cbor.Unmarshal(raw, &sg); err != nil {
			return fmt.Errorf("slot_gen: %w", err)
		}
		d.SlotGen = sg
	}
	if raw, ok := fields[oplog.DeviceManual]; ok {
		var manual bool
		if err := cbor.Unmarshal(raw, &manual); err != nil {
			return fmt.Errorf("manual: %w", err)
		}
		d.Manual = manual
	}
	if ck, nonce, ok := decodeCreatorPair(fields, oplog.DeviceCreatorKey, oplog.DeviceIDNonce); ok {
		d.CreatorKey = ck
		d.IDNonce = nonce
	}
	return nil
}

func deviceRowInsertable(d Device) bool {
	if d.UserID == "" || d.Kind == "" {
		return false
	}
	if d.Manual {
		return d.BoxKey == nil
	}
	return d.BoxKey != nil && len(*d.BoxKey) == boxKeyLen*2
}

func decodeOptionalGrace(fields map[uint64]cbor.RawMessage, fieldID uint64) *int64 {
	raw, ok := fields[fieldID]
	if !ok {
		return nil
	}
	var g uint64
	if err := cbor.Unmarshal(raw, &g); err != nil || g > math.MaxInt64 {
		return nil
	}
	v := int64(g)
	return &v
}

func decodeCreatorPair(fields map[uint64]cbor.RawMessage, keyField, nonceField uint64) (keyHex, nonceHex string, ok bool) {
	rawK, hasK := fields[keyField]
	rawN, hasN := fields[nonceField]
	if !hasK || !hasN {
		return "", "", false
	}
	var k, n []byte
	if err := cbor.Unmarshal(rawK, &k); err != nil || len(k) != 32 {
		return "", "", false
	}
	if err := cbor.Unmarshal(rawN, &n); err != nil || len(n) != idNonceLen {
		return "", "", false
	}
	return hex.EncodeToString(k), hex.EncodeToString(n), true
}
