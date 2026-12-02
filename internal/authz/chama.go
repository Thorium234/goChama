package authz

const ActiveMembership = "ACTIVE"

func CanReadChama(memberID *string, membershipStatus string) bool {
	return memberID != nil && *memberID != "" && membershipStatus == ActiveMembership
}
