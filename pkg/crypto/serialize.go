package crypto

import (
	"errors"

	blst "github.com/supranational/blst/bindings/go"
)

// DeserializeG1 validates and returns a G1 point from compressed bytes.
func DeserializeG1(data []byte) (PointG1, error) {
	pt := new(blst.P1Affine)
	if pt.Uncompress(data) == nil {
		return nil, errors.New("invalid G1 point: deserialization failed")
	}
	// Rejects the infinity and enforces the subgroup check in one call.
	if !pt.SigValidate(true) {
		return nil, errors.New("invalid G1 point: infinity or not in correct subgroup")
	}

	p := new(blst.P1)
	p.FromAffine(pt)

	return &G1Point{inner: p}, nil
}

// DeserializeG2 validates and returns a G2 point from compressed bytes.
func DeserializeG2(data []byte) (PointG2, error) {
	pt := new(blst.P2Affine)

	if pt.Uncompress(data) == nil {
		return nil, errors.New("invalid G2 point: deserialization failed")
	}
	if !pt.KeyValidate() {
		return nil, errors.New("invalid G2 point: infinity or not in correct subgroup")
	}
	p := new(blst.P2)
	p.FromAffine(pt)

	return &G2Point{inner: p}, nil
}
