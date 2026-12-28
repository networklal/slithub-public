// Copyright 2026 The Gitea Authors. All rights reserved.
// SPDX-License-Identifier: MIT

package registry

// Per-endpoint cost and server-time limit keys (contract X7 section 3, BR-PLANS-06-004).
const (
	KeyRatelimitEndpointPointsLimit  = "ratelimit.endpoint_points_limit"
	KeyRatelimitEndpointPointsWindow = "ratelimit.endpoint_points_window"
	KeyRatelimitWritePoints          = "ratelimit.write_points"
	KeyRatelimitCPUTimeLimit         = "ratelimit.cpu_time_limit"
	KeyRatelimitCPUTimeWindow        = "ratelimit.cpu_time_window"
)

func init() {
	register(
		instanceLimit(KeyRatelimitEndpointPointsLimit, "points", "REST points one client may spend on one path per window, secondary; 0 disables; reference 900 per 60 s (BR-PLANS-06-004).", 900, 0, 1000000),
		instanceLimit(KeyRatelimitEndpointPointsWindow, "seconds", "Length of the fixed window of ratelimit.endpoint_points_limit; reference 60.", 60, 1, 86400),
		instanceLimit(KeyRatelimitWritePoints, "points", "Points a POST, PUT, PATCH or DELETE request costs; a read costs one point.", 5, 1, 1000),
		instanceLimit(KeyRatelimitCPUTimeLimit, "milliseconds", "Server time one client's REST requests may take per window, secondary; 0 disables; reference 90 s per 60 s.", 90000, 0, 86400000),
		instanceLimit(KeyRatelimitCPUTimeWindow, "seconds", "Length of the fixed window of ratelimit.cpu_time_limit; reference 60.", 60, 1, 86400),
	)
}
