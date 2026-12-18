package jose

import (
	"errors"
	"math/big"
)

var errTest = errors.New("the token said no")

// ecdsaInt is a tiny helper so the tests can rebuild R and S from the
// fixed-width halves of a P1363 signature.
type ecdsaInt struct{ v *big.Int }

func (e *ecdsaInt) fromBytes(b []byte) *ecdsaInt {
	e.v = new(big.Int).SetBytes(b)
	return e
}
