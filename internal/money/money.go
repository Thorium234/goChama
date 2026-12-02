package money

import (
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
)

// Amount stores hundredths of the currency unit, avoiding binary floating point.
type Amount int64

const maxWholeUnits int64 = 9_999_999_999_999_999

func Parse(raw string) (Amount, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return 0, errors.New("amount is required")
	}
	negative := false
	if value[0] == '-' || value[0] == '+' {
		negative = value[0] == '-'
		value = value[1:]
	}
	parts := strings.Split(value, ".")
	if len(parts) > 2 || parts[0] == "" && (len(parts) != 2 || parts[1] == "") {
		return 0, errors.New("invalid decimal amount")
	}
	wholePart := parts[0]
	if wholePart == "" {
		wholePart = "0"
	}
	whole, err := strconv.ParseInt(wholePart, 10, 64)
	if err != nil || whole > maxWholeUnits {
		return 0, errors.New("amount is out of range")
	}
	fraction := ""
	if len(parts) == 2 {
		fraction = parts[1]
	}
	for _, r := range fraction {
		if r < '0' || r > '9' {
			return 0, errors.New("invalid decimal amount")
		}
	}
	if len(fraction) > 18 {
		return 0, errors.New("amount has too many decimal places")
	}
	cents := int64(0)
	if len(fraction) > 0 {
		two := fraction
		if len(two) > 2 {
			two = two[:2]
		}
		for len(two) < 2 {
			two += "0"
		}
		cents, _ = strconv.ParseInt(two, 10, 64)
		if len(fraction) > 2 && fraction[2] >= '5' {
			cents++
		}
	}
	if cents == 100 {
		whole++
		cents = 0
	}
	if whole > maxWholeUnits {
		return 0, errors.New("amount is out of range")
	}
	if whole > (math.MaxInt64-cents)/100 {
		return 0, errors.New("amount is out of range")
	}
	result := Amount(whole*100 + cents)
	if negative {
		result = -result
	}
	return result, nil
}

func ParseInput(raw string) (Amount, error) {
	value := strings.TrimSpace(raw)
	unsigned := strings.TrimPrefix(strings.TrimPrefix(value, "-"), "+")
	parts := strings.Split(unsigned, ".")
	if len(parts) > 2 || len(parts) == 2 && len(parts[1]) > 2 {
		return 0, errors.New("amount must have at most two decimal places")
	}
	return Parse(value)
}

func (a Amount) String() string {
	value := int64(a)
	if value < 0 {
		return fmt.Sprintf("-%d.%02d", -(value / 100), -(value % 100))
	}
	return fmt.Sprintf("%d.%02d", value/100, value%100)
}

func (a Amount) Add(other Amount) (Amount, error) {
	if other > 0 && a > Amount(math.MaxInt64)-other || other < 0 && a < Amount(math.MinInt64)-other {
		return 0, errors.New("amount overflow")
	}
	return a + other, nil
}

func (a Amount) IsPositive() bool { return a > 0 }

func (a Amount) IsNegative() bool { return a < 0 }
