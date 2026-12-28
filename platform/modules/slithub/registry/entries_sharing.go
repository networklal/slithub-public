// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Invitation periods and limits (contract S31 section 3, BR-ORG-02-005).
const (
	KeyInviteReminderFirstDays  = "invite.reminder_first_days"
	KeyInviteReminderSecondDays = "invite.reminder_second_days"
	KeyInviteReminderThirdDays  = "invite.reminder_third_days"
	KeyInviteDeleteDays         = "invite.delete_days"
	KeyInviteExpiryNoticeDays   = "invite.expiry_notice_days"
	KeyInviteMaxPending         = "invite.max_pending"
)

// KeySharingWithinHierarchy limits shares to groups within the hierarchy of the owning group (BR-ORG-02-027 Rule 3
// option 2, contract X16b Default D-7).
const KeySharingWithinHierarchy = "sharing.within_hierarchy"

// InviteReminderKeys are the three reminder thresholds; their order does not matter (RunDue sorts the values).
var InviteReminderKeys = []string{KeyInviteReminderFirstDays, KeyInviteReminderSecondDays, KeyInviteReminderThirdDays}

func init() {
	day := func(key, desc string, def, maxDays int64) *Entry {
		return &Entry{
			Key: key, Unit: "days", Kind: KindLimit, Type: TypeInt,
			Description: desc,
			Default:     func() any { return def },
			Min:         1, Max: maxDays,
			Scopes:    []ScopeKind{ScopeInstance},
			AdminOnly: true,
		}
	}
	notice := day(KeyInviteExpiryNoticeDays, "Days before an access expiry the member gets a notice; 0 sends none (BR-ORG-02-005 Rule 3).", 7, 365)
	notice.Min = 0
	register(
		day(KeyInviteReminderFirstDays, "Days after an unaccepted e-mail invitation the first reminder goes (BR-ORG-02-005 #1).", 2, 365),
		day(KeyInviteReminderSecondDays, "Days after an unaccepted e-mail invitation the second reminder goes (BR-ORG-02-005 #1).", 5, 365),
		day(KeyInviteReminderThirdDays, "Days after an unaccepted e-mail invitation the third reminder goes (BR-ORG-02-005 #1).", 10, 365),
		day(KeyInviteDeleteDays, "Days after which an unaccepted e-mail invitation is deleted (BR-ORG-02-005 #2).", 90, 3650),
		notice,
		&Entry{
			Key: KeyInviteMaxPending, Unit: "invitations", Kind: KindLimit, Type: TypeInt,
			Description: "Most pending e-mail invitations per organisation (BR-ORG-02-005, A-40).",
			Default:     func() any { return int64(500) },
			Min:         1, Max: 100000,
			Scopes:   []ScopeKind{ScopeInstance, ScopeOrg},
			Lockable: true, AdminOnly: true,
		},
		&Entry{
			Key: KeySharingWithinHierarchy, Kind: KindSwitch, Type: TypeBool,
			Description: "Shares of projects and groups go only to groups within the hierarchy of the owning group (BR-ORG-02-027 Rule 3).",
			Default:     func() any { return false },
			Scopes:      []ScopeKind{ScopeInstance, ScopeOrg},
			Lockable:    true,
		},
	)
}
