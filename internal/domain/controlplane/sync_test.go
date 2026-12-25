package controlplane_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"meshvpn.local/admin-api/internal/domain/controlplane"
	"meshvpn.local/admin-api/internal/domain/signing"
	"meshvpn.local/core/chain"
	"meshvpn.local/core/hlc"
	"meshvpn.local/core/oplog"
	"meshvpn.local/core/sync"
)

type syncFixture struct {
	t         *testing.T
	netID     chain.Hash
	head      chain.Hash
	caller    sync.Caller
	authStore *sync.MemStore
	authority *sync.Authority
	adminKey  *controlplane.Submitter
	rootOp    []byte
	adminOp1  []byte
	adminOp2  []byte
	now       hlc.Timestamp
}

func newSyncFixture(t *testing.T) *syncFixture {
	t.Helper()
	_, aums, netID, head, chainState, rootKey, adminKey, now := newUsersChainFixture(t)
	del, err := signing.NewDelegatedSigner(chainState, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	netHex := hex.EncodeToString(netID[:])
	kid := del.KeyID()
	store := newMemSignerStore(controlplane.SignerState{
		NetworkID:   netHex,
		KeyID:       hex.EncodeToString(kid[:]),
		KeyRole:     "admin",
		Incarnation: 1,
	})
	authStore := sync.NewMemStore()
	if _, err := authStore.AddAUMsAtomic(aums); err != nil {
		t.Fatal(err)
	}
	authority := sync.NewAuthority(sync.AuthorityConfig{
		NetworkID:   netID,
		AuthorityID: [32]byte{0x09},
		Store:       authStore,
		Clock:       fixedClock(now.Physical()),
	})
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}
	client := &fakeAuthorityClient{
		submitFn: func(req *sync.SubmitOpRequest) (*sync.SubmitOpResponse, error) {
			return authority.SubmitOp(caller, req)
		},
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			return authority.SyncDigest(caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			return authority.SyncOps(caller, req)
		},
	}
	signer, err := controlplane.NewSigner(del, 0, oplog.Hash{})
	if err != nil {
		t.Fatal(err)
	}
	sub, err := controlplane.NewSubmitter(signer, store, client, fixedDomainClock{t: time.Unix(1_700_000_000, 0).UTC()})
	if err != nil {
		t.Fatal(err)
	}

	ctx := context.Background()
	u1 := bytes.Repeat([]byte{0x11}, 16)
	u2 := bytes.Repeat([]byte{0x22}, 16)
	n1, n2 := "alice", "alice-renamed"
	_, h1, err := sub.SubmitUserPut(ctx, controlplane.UserPut{
		UserID:      u1,
		DisplayName: &n1,
		Status:      controlplane.UserStatusActive,
		Time:        now.Uint64() + 1,
	})
	if err != nil {
		t.Fatalf("submit adminOp1: %v", err)
	}
	_, h2, err := sub.SubmitUserPut(ctx, controlplane.UserPut{
		UserID:      u1,
		DisplayName: &n2,
		Deps:        []oplog.Hash{h1},
		Time:        now.Uint64() + 2,
	})
	if err != nil {
		t.Fatalf("submit adminOp2: %v", err)
	}

	rootName := "cli-user"
	rOp, err := controlplane.BuildUserPutOp(controlplane.UserPut{
		UserID:      u2,
		DisplayName: &rootName,
		Status:      controlplane.UserStatusActive,
		Time:        now.Uint64() + 3,
	})
	if err != nil {
		t.Fatal(err)
	}
	rootPub := rootKey.Public()
	rootKID := chain.KeyIDOf(chain.KeyTypeEd25519, rootPub[:])
	rOp.Network = bytes.Clone(netID[:])
	rOp.Author = oplog.SignerID{Key: bytes.Clone(rootKID[:]), Incarnation: 1}
	rOp.Seq = 1
	rOp.TrustHead = bytes.Clone(head[:])
	if err := rOp.Sign(rootKey); err != nil {
		t.Fatal(err)
	}
	rootRaw, err := rOp.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authority.SubmitOp(sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(rootKID[:])}, &sync.SubmitOpRequest{
		Version:   sync.ProtocolVersion,
		NetworkID: bytes.Clone(netID[:]),
		Op:        rootRaw,
	}); err != nil {
		t.Fatalf("submit rootOp: %v", err)
	}

	copies1, _ := authStore.GetOps(h1)
	copies2, _ := authStore.GetOps(h2)

	return &syncFixture{
		t:         t,
		netID:     netID,
		head:      head,
		caller:    caller,
		authStore: authStore,
		authority: authority,
		adminKey:  sub,
		rootOp:    rootRaw,
		adminOp1:  copies1[0],
		adminOp2:  copies2[0],
		now:       now,
	}
}

func TestSyncNetworkOplogRejectsPartialAndTamperedResponses(t *testing.T) {
	fx := newSyncFixture(t)
	ctx := context.Background()

	// Baseline succeeds and produces a matching snapshot.
	baseClient := &fakeAuthorityClient{
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			return fx.authority.SyncDigest(fx.caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			return fx.authority.SyncOps(fx.caller, req)
		},
	}
	snap, err := controlplane.SyncNetworkOplog(ctx, baseClient, fx.netID)
	if err != nil {
		t.Fatalf("baseline SyncNetworkOplog: %v", err)
	}
	if snap.OpCount != 3 || snap.Set.Len() != 3 || len(snap.Authors) != 2 {
		t.Fatalf("unexpected baseline snapshot: opCount=%d setLen=%d authors=%d", snap.OpCount, snap.Set.Len(), len(snap.Authors))
	}

	cases := []struct {
		name   string
		client func() *fakeAuthorityClient
	}{
		{
			name: "partial response omits one op from author",
			client: func() *fakeAuthorityClient {
				return &fakeAuthorityClient{
					digestFn: baseClient.digestFn,
					opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
						resp, err := baseClient.opsFn(req)
						if err != nil || len(resp.Ops) < 2 {
							return resp, err
						}
						resp.Ops = resp.Ops[:1]
						resp.NextCursor = nil
						return resp, nil
					},
				}
			},
		},
		{
			name: "partial response omits entire second author",
			client: func() *fakeAuthorityClient {
				var dropped bool
				return &fakeAuthorityClient{
					digestFn: baseClient.digestFn,
					opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
						resp, err := baseClient.opsFn(req)
						if err != nil || len(req.Ranges) == 0 {
							return resp, err
						}
						if !dropped {
							dropped = true
							resp.Ops = nil
							resp.NextCursor = nil
						}
						return resp, nil
					},
				}
			},
		},
		{
			name: "tampered OpCount",
			client: func() *fakeAuthorityClient {
				return &fakeAuthorityClient{
					digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
						resp, err := baseClient.digestFn(req)
						if err != nil || req.Mode != sync.DigestSummary {
							return resp, err
						}
						resp.OpCount++
						return resp, nil
					},
					opsFn: baseClient.opsFn,
				}
			},
		},
		{
			name: "tampered OpsDigest",
			client: func() *fakeAuthorityClient {
				return &fakeAuthorityClient{
					digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
						resp, err := baseClient.digestFn(req)
						if err != nil || req.Mode != sync.DigestSummary {
							return resp, err
						}
						resp.OpsDigest = bytes.Clone(resp.OpsDigest)
						resp.OpsDigest[0] ^= 0xff
						return resp, nil
					},
					opsFn: baseClient.opsFn,
				}
			},
		},
		{
			name: "tampered author FrontierHash",
			client: func() *fakeAuthorityClient {
				return &fakeAuthorityClient{
					digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
						resp, err := baseClient.digestFn(req)
						if err != nil || req.Mode != sync.DigestSummary {
							return resp, err
						}
						resp.Authors[0].FrontierHash = bytes.Clone(resp.Authors[0].FrontierHash)
						resp.Authors[0].FrontierHash[0] ^= 0xaa
						return resp, nil
					},
					opsFn: baseClient.opsFn,
				}
			},
		},
		{
			name: "tampered author MaxHLC",
			client: func() *fakeAuthorityClient {
				return &fakeAuthorityClient{
					digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
						resp, err := baseClient.digestFn(req)
						if err != nil || req.Mode != sync.DigestSummary {
							return resp, err
						}
						resp.Authors[0].MaxHLC++
						return resp, nil
					},
					opsFn: baseClient.opsFn,
				}
			},
		},
		{
			name: "summary OpsDigest changes mid-pagination",
			client: func() *fakeAuthorityClient {
				var page int
				return &fakeAuthorityClient{
					digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
						resp, err := baseClient.digestFn(req)
						if err != nil || req.Mode != sync.DigestSummary {
							return resp, err
						}
						if page == 0 && len(resp.Authors) == 2 {
							page++
							resp.Authors = resp.Authors[:1]
							resp.NextCursor = []byte("page2")
							return resp, nil
						}
						resp.Authors = resp.Authors[1:]
						resp.NextCursor = nil
						resp.OpsDigest = bytes.Clone(resp.OpsDigest)
						resp.OpsDigest[0] ^= 0x01
						return resp, nil
					},
					opsFn: baseClient.opsFn,
				}
			},
		},
		{
			name: "duplicate author frontier across summary pages",
			client: func() *fakeAuthorityClient {
				var page int
				return &fakeAuthorityClient{
					digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
						resp, err := baseClient.digestFn(req)
						if err != nil || req.Mode != sync.DigestSummary {
							return resp, err
						}
						if page == 0 {
							page++
							resp.Authors = resp.Authors[:1]
							resp.NextCursor = []byte("dup")
							return resp, nil
						}
						resp.Authors = resp.Authors[:1]
						resp.NextCursor = nil
						return resp, nil
					},
					opsFn: baseClient.opsFn,
				}
			},
		},
		{
			name: "extra unexpected op returned by SyncOps",
			client: func() *fakeAuthorityClient {
				_, _, _, _, _, rootKey, _, now := newUsersChainFixture(t)
				uid := bytes.Repeat([]byte{0x99}, 16)
				nm := "extra"
				op, err := controlplane.BuildUserPutOp(controlplane.UserPut{
					UserID: uid, DisplayName: &nm, Status: controlplane.UserStatusActive, Time: now.Uint64() + 99,
				})
				if err != nil {
					t.Fatal(err)
				}
				pub := rootKey.Public()
				kid := chain.KeyIDOf(chain.KeyTypeEd25519, pub[:])
				op.Network = bytes.Clone(fx.netID[:])
				op.Author = oplog.SignerID{Key: bytes.Clone(kid[:]), Incarnation: 1}
				op.Seq = 2
				op.TrustHead = bytes.Clone(fx.head[:])
				if err := op.Sign(rootKey); err != nil {
					t.Fatal(err)
				}
				extraRaw, err := op.Encode()
				if err != nil {
					t.Fatal(err)
				}
				return &fakeAuthorityClient{
					digestFn: baseClient.digestFn,
					opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
						resp, err := baseClient.opsFn(req)
						if err != nil || len(req.Ranges) == 0 {
							return resp, err
						}
						resp.Ops = append(resp.Ops, extraRaw)
						return resp, nil
					},
				}
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := controlplane.SyncNetworkOplog(ctx, tc.client(), fx.netID); !errors.Is(err, controlplane.ErrOplogSyncFailed) {
				t.Fatalf("got err=%v, want ErrOplogSyncFailed", err)
			}
		})
	}
}

func TestSyncNetworkOplogRejectsOlderButConsistentSummary(t *testing.T) {
	ctx := context.Background()
	_, aums, netID, head, chainState, _, adminKey, now := newUsersChainFixture(t)
	del, err := signing.NewDelegatedSigner(chainState, netID, head, adminKey, 1)
	if err != nil {
		t.Fatal(err)
	}
	kid := del.KeyID()
	caller := sync.Caller{Role: sync.CallerAdmin, ID: hex.EncodeToString(kid[:])}

	buildAuthority := func(ops [][]byte) (*sync.Authority, *sync.MemStore) {
		st := sync.NewMemStore()
		if _, err := st.AddAUMsAtomic(aums); err != nil {
			t.Fatal(err)
		}
		for _, raw := range ops {
			if _, _, err := st.PutOp(raw); err != nil {
				t.Fatal(err)
			}
		}
		return sync.NewAuthority(sync.AuthorityConfig{
			NetworkID:   netID,
			AuthorityID: [32]byte{0x04},
			Store:       st,
			Clock:       fixedClock(now.Physical()),
		}), st
	}

	signAdmin := func(seq uint64, prev oplog.Hash, userByte byte, name string, ts uint64) ([]byte, oplog.Hash) {
		op, err := controlplane.BuildUserPutOp(controlplane.UserPut{
			UserID:      bytes.Repeat([]byte{userByte}, 16),
			DisplayName: &name,
			Status:      controlplane.UserStatusActive,
			Time:        ts,
		})
		if err != nil {
			t.Fatal(err)
		}
		op.Network = bytes.Clone(netID[:])
		op.Author = oplog.SignerID{Key: bytes.Clone(kid[:]), Incarnation: 1}
		op.Seq = seq
		if seq > 1 {
			op.PrevByAuthor = bytes.Clone(prev[:])
		}
		op.TrustHead = bytes.Clone(head[:])
		if err := op.Sign(adminKey); err != nil {
			t.Fatal(err)
		}
		h, err := op.Hash()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := op.Encode()
		if err != nil {
			t.Fatal(err)
		}
		return raw, h
	}
	raw1, h1 := signAdmin(1, oplog.Hash{}, 0x10, "u1", now.Uint64()+1)
	raw2, _ := signAdmin(2, h1, 0x20, "u2", now.Uint64()+2)
	raw2Fork, h2Fork := signAdmin(2, h1, 0x30, "u2-backup-fork", now.Uint64()+20)
	raw3Fork, _ := signAdmin(3, h2Fork, 0x40, "u3-backup-fork", now.Uint64()+30)

	// Authority at newer state {op1, op2}.
	newerAuth, _ := buildAuthority([][]byte{raw1, raw2})
	newerClient := &fakeAuthorityClient{
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			return newerAuth.SyncDigest(caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			return newerAuth.SyncOps(caller, req)
		},
	}
	newerSnap, err := controlplane.SyncNetworkOplog(ctx, newerClient, netID)
	if err != nil {
		t.Fatalf("sync newer: %v", err)
	}
	wm, err := controlplane.ComputeWatermark(netID, head, newerSnap.Set)
	if err != nil {
		t.Fatalf("ComputeWatermark: %v", err)
	}

	// 1. Older-but-consistent authority {op1} must be rejected at DigestSummary
	// before SyncOps is called for ops.
	olderAuth, _ := buildAuthority([][]byte{raw1})
	var opsRangesRequested int
	olderClient := &fakeAuthorityClient{
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			return olderAuth.SyncDigest(caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			if len(req.Ranges) > 0 {
				opsRangesRequested++
			}
			return olderAuth.SyncOps(caller, req)
		},
	}
	_, err = controlplane.SyncNetworkOplogWithWatermark(ctx, olderClient, netID, &wm)
	if !errors.Is(err, controlplane.ErrOplogSyncFailed) || !errors.Is(err, controlplane.ErrStaleWatermark) {
		t.Fatalf("older-but-consistent summary: got err=%v, want ErrOplogSyncFailed+ErrStaleWatermark", err)
	}
	if opsRangesRequested != 0 {
		t.Fatalf("expected early rejection before fetching op ranges, got %d range requests", opsRangesRequested)
	}

	// 2. Divergent-but-consistent authority {op1, op2Fork} (same OpCount=2,
	// same MaxSeq=2, higher MaxHLC) must also be rejected.
	forkAuth, _ := buildAuthority([][]byte{raw1, raw2Fork})
	forkClient := &fakeAuthorityClient{
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			return forkAuth.SyncDigest(caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			return forkAuth.SyncOps(caller, req)
		},
	}
	_, err = controlplane.SyncNetworkOplogWithWatermark(ctx, forkClient, netID, &wm)
	if !errors.Is(err, controlplane.ErrOplogSyncFailed) || !errors.Is(err, controlplane.ErrStaleWatermark) {
		t.Fatalf("divergent same-count summary: got err=%v, want ErrOplogSyncFailed+ErrStaleWatermark", err)
	}

	// 3. Divergent backup-restore authority {op1, op2Fork, op3Fork} with higher
	// OpCount=3, higher ContiguousSeq=3, higher MaxSeq=3, and higher MaxHLC,
	// yet missing previously projected op2, must also be rejected.
	longerForkAuth, _ := buildAuthority([][]byte{raw1, raw2Fork, raw3Fork})
	longerForkClient := &fakeAuthorityClient{
		digestFn: func(req *sync.SyncDigestRequest) (*sync.SyncDigestResponse, error) {
			return longerForkAuth.SyncDigest(caller, req)
		},
		opsFn: func(req *sync.SyncOpsRequest) (*sync.SyncOpsResponse, error) {
			return longerForkAuth.SyncOps(caller, req)
		},
	}
	_, err = controlplane.SyncNetworkOplogWithWatermark(ctx, longerForkClient, netID, &wm)
	if !errors.Is(err, controlplane.ErrOplogSyncFailed) || !errors.Is(err, controlplane.ErrStaleWatermark) {
		t.Fatalf("divergent higher-count summary: got err=%v, want ErrOplogSyncFailed+ErrStaleWatermark", err)
	}

	// 4. Re-syncing the exact same newer state remains valid and idempotent.
	if _, err := controlplane.SyncNetworkOplogWithWatermark(ctx, newerClient, netID, &wm); err != nil {
		t.Fatalf("idempotent re-sync against watermark failed: %v", err)
	}
}
