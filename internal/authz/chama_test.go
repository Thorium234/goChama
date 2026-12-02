package authz

import "testing"

func TestChamaReadRequiresLinkedMemberAndActiveMembership(t *testing.T) {
	member := "member-1"
	tests := []struct {
		name   string
		id     *string
		status string
		want   bool
	}{
		{name: "active member", id: &member, status: "ACTIVE", want: true},
		{name: "inactive membership", id: &member, status: "INACTIVE", want: false},
		{name: "unlinked account", status: "ACTIVE", want: false},
		{name: "missing membership", id: &member, status: "", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := CanReadChama(test.id, test.status); got != test.want {
				t.Fatalf("CanReadChama() = %v, want %v", got, test.want)
			}
		})
	}
}
