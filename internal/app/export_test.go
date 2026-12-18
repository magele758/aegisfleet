package app

import "time"

func (c *ControlPlane) LastSuccessfulPollForTest() time.Time {
	if last := c.lastPoll.Load(); last != nil {
		return *last
	}
	return time.Time{}
}
