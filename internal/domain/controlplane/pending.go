package controlplane

import (
	"encoding/hex"

	"meshvpn.local/core/oplog"
)

// PendingOperation checks the stored operation against its author slot before
// displaying it or allowing an operator to retire that incarnation.
func (s SignerState) PendingOperation() (*oplog.Op, error) {
	p := s.PendingOp
	if p == nil {
		return nil, ErrNoPendingOp
	}
	op, err := oplog.Decode(p.Op)
	if err != nil || len(op.Signatures) == 0 || len(op.Network) != 32 || len(op.Author.Key) != 32 ||
		hex.EncodeToString(op.Network) != s.NetworkID || hex.EncodeToString(op.Author.Key) != s.KeyID ||
		op.Author.Incarnation != s.Incarnation || p.Incarnation != s.Incarnation ||
		op.Seq != p.Seq || p.Seq != s.LastSeq+1 || hex.EncodeToString(op.PrevByAuthor) != s.PrevOpHash {
		return nil, ErrChainConflict
	}
	h, err := op.Hash()
	if err != nil || h.IsZero() || hex.EncodeToString(h[:]) != p.OpHash {
		return nil, ErrChainConflict
	}
	return op, nil
}
