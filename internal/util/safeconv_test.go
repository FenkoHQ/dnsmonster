package util

import (
	"math"
	"strconv"
	"testing"
)

// is64Bit gates inputs that only exist where int is 64 bits wide. The 32-bit
// ARM build must still compile and run this file.
const is64Bit = strconv.IntSize == 64

type convCase[I, O any] struct {
	name string
	in   I
	want O
}

// checkConv runs one conversion over its cases.
func checkConv[I any, O comparable](t *testing.T, fn func(I) O, cases []convCase[I, O]) {
	t.Helper()

	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if got := fn(tt.in); got != tt.want {
				t.Errorf("got %v for %v, want %v", got, tt.in, tt.want)
			}
		})
	}
}

// Unsigned sources can only overflow upwards: values past the target's
// maximum must clamp to it instead of wrapping to a small or negative number.
func TestSafeConvUnsigned(t *testing.T) {
	t.Run("UintToInt", func(t *testing.T) {
		checkConv(t, SafeUintToInt, []convCase[uint, int]{
			{"zero", 0, 0},
			{"in range", 1500, 1500},
			{"max int", uint(math.MaxInt), math.MaxInt},
			{"max int plus one", uint(math.MaxInt) + 1, math.MaxInt},
			{"max uint", math.MaxUint, math.MaxInt},
		})
	})

	t.Run("UintToInt64", func(t *testing.T) {
		cases := []convCase[uint, int64]{
			{"zero", 0, 0},
			{"in range", 1500, 1500},
			{"max uint32", math.MaxUint32, math.MaxUint32},
		}
		if is64Bit {
			// built at run time: the constant does not fit a 32-bit uint
			var wide uint64 = math.MaxInt64
			maxInt64 := uint(wide)
			cases = append(cases,
				convCase[uint, int64]{"max int64", maxInt64, math.MaxInt64},
				convCase[uint, int64]{"max int64 plus one", maxInt64 + 1, math.MaxInt64},
				convCase[uint, int64]{"max uint", math.MaxUint, math.MaxInt64},
			)
		}
		checkConv(t, SafeUintToInt64, cases)
	})

	t.Run("UintToUint16", func(t *testing.T) {
		checkConv(t, SafeUintToUint16, []convCase[uint, uint16]{
			{"zero", 0, 0},
			{"in range", 53, 53},
			{"max uint16", math.MaxUint16, math.MaxUint16},
			{"max uint16 plus one", math.MaxUint16 + 1, math.MaxUint16},
			{"max uint", math.MaxUint, math.MaxUint16},
		})
	})

	t.Run("Uint32ToUint16", func(t *testing.T) {
		checkConv(t, SafeUint32ToUint16, []convCase[uint32, uint16]{
			{"zero", 0, 0},
			{"in range", 53, 53},
			{"max uint16", math.MaxUint16, math.MaxUint16},
			{"max uint16 plus one", math.MaxUint16 + 1, math.MaxUint16},
			{"max uint32", math.MaxUint32, math.MaxUint16},
		})
	})

	t.Run("Uint64ToInt64", func(t *testing.T) {
		checkConv(t, SafeUint64ToInt64, []convCase[uint64, int64]{
			{"zero", 0, 0},
			{"in range", 1500, 1500},
			{"max int64", math.MaxInt64, math.MaxInt64},
			{"max int64 plus one", math.MaxInt64 + 1, math.MaxInt64},
			{"max uint64", math.MaxUint64, math.MaxInt64},
		})
	})
}

// Signed sources overflow both ways: negatives must clamp to zero and
// values past the target's maximum must clamp to it.
func TestSafeConvSigned(t *testing.T) {
	t.Run("IntToUint", func(t *testing.T) {
		checkConv(t, SafeIntToUint, []convCase[int, uint]{
			{"min int", math.MinInt, 0},
			{"minus one", -1, 0},
			{"zero", 0, 0},
			{"in range", 1500, 1500},
			{"max int", math.MaxInt, uint(math.MaxInt)},
		})
	})

	t.Run("IntToUint8", func(t *testing.T) {
		checkConv(t, SafeIntToUint8, []convCase[int, uint8]{
			{"min int", math.MinInt, 0},
			{"minus one", -1, 0},
			{"zero", 0, 0},
			{"in range", 17, 17},
			{"max uint8", math.MaxUint8, math.MaxUint8},
			{"max uint8 plus one", math.MaxUint8 + 1, math.MaxUint8},
			{"max int", math.MaxInt, math.MaxUint8},
		})
	})

	t.Run("IntToUint16", func(t *testing.T) {
		checkConv(t, SafeIntToUint16, []convCase[int, uint16]{
			{"min int", math.MinInt, 0},
			{"minus one", -1, 0},
			{"zero", 0, 0},
			{"in range", 53, 53},
			{"max uint16", math.MaxUint16, math.MaxUint16},
			{"max uint16 plus one", math.MaxUint16 + 1, math.MaxUint16},
			{"max int", math.MaxInt, math.MaxUint16},
		})
	})

	t.Run("IntToUint32", func(t *testing.T) {
		cases := []convCase[int, uint32]{
			{"min int", math.MinInt, 0},
			{"minus one", -1, 0},
			{"zero", 0, 0},
			{"in range", 70000, 70000},
			{"max int32", math.MaxInt32, math.MaxInt32},
		}
		if is64Bit {
			// built at run time: the constant does not fit a 32-bit int
			var wide int64 = math.MaxUint32
			maxUint32 := int(wide)
			cases = append(cases,
				convCase[int, uint32]{"max uint32", maxUint32, math.MaxUint32},
				convCase[int, uint32]{"max uint32 plus one", maxUint32 + 1, math.MaxUint32},
				convCase[int, uint32]{"max int", math.MaxInt, math.MaxUint32},
			)
		}
		checkConv(t, SafeIntToUint32, cases)
	})

	t.Run("Int32ToUint8", func(t *testing.T) {
		checkConv(t, SafeInt32ToUint8, []convCase[int32, uint8]{
			{"min int32", math.MinInt32, 0},
			{"minus one", -1, 0},
			{"zero", 0, 0},
			{"in range", 17, 17},
			{"max uint8", math.MaxUint8, math.MaxUint8},
			{"max uint8 plus one", math.MaxUint8 + 1, math.MaxUint8},
			{"max int32", math.MaxInt32, math.MaxUint8},
		})
	})
}
