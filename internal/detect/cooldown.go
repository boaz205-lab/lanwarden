package detect 

import "time"

type Cooldown struct {
	Every time.Duration
	last map[string]time.Time
}

func (c *Cooldown) Allow(key string, now time.Time) bool {
	if c.last == nil {
		c.last = map[string]time.Time{}
	}
	if t, ok := c.last[key]; ok && now.Sub(t) < c.Every {
		return false
	}
	c.last[key] = now
	return true
}