package auth

import (
	"strconv"
	"strings"
	"time"

	"agy-muse-mcp/internal/config"
)

// MintTaskToken issues a short-lived HMAC-SHA256 Bearer token scoped strictly to one Antigravity task.
func (g *Guard) MintTaskToken(taskID string, ttl time.Duration) string {
	return g.MintTaskTokenWithGen(taskID, 0, ttl)
}

// MintTaskTokenWithGen binds an ephemeral task token to a specific execution generation (runGen)
// so requeued/resumed tasks never re-activate tokens from an earlier conversation.
func (g *Guard) MintTaskTokenWithGen(taskID string, runGen int, ttl time.Duration) string {
	taskID = strings.TrimSpace(taskID)
	if !reSafeTaskID.MatchString(taskID) || runGen < 0 {
		return ""
	}
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	exp := strconv.FormatInt(time.Now().Add(ttl).Unix(), 10)
	nonce := config.RandomHex(6)
	if runGen > 0 {
		genStr := strconv.Itoa(runGen)
		sig := g.SignDomain(DomainTaskTok, "ephem-task-v2:"+taskID+":"+genStr+":"+exp+":"+nonce, 32)
		if sig == "" {
			return ""
		}
		return "amt." + taskID + "." + genStr + "." + exp + "." + nonce + "." + sig
	}
	sig := g.SignDomain(DomainTaskTok, "ephem-task:"+taskID+":"+exp+":"+nonce, 32)
	if sig == "" {
		return ""
	}
	return "amt." + taskID + "." + exp + "." + nonce + "." + sig
}

func (g *Guard) checkTaskActive(taskID string, wantGen int) bool {
	genFn := g.taskGenFn.Load()
	actFn := g.taskActiveFn.Load()
	if genFn == nil && actFn == nil {
		return true
	}
	now := time.Now()
	if ent, ok := g.taskActiveCache.Get(taskID); ok && now.Before(ent.expiresAt) {
		if !ent.active {
			return false
		}
		return wantGen == 0 || ent.runGen == wantGen
	}
	var active bool
	var curGen int
	if genFn != nil {
		curGen, active = (*genFn)(taskID)
	} else {
		active = (*actFn)(taskID)
	}
	g.taskActiveCache.Add(taskID, taskActiveEntry{active: active, runGen: curGen, expiresAt: now.Add(taskActiveCacheTTL)})
	if !active {
		return false
	}
	return wantGen == 0 || curGen == wantGen
}

// verifyTaskToken returns (principal, ok, sigValid). sigValid=true with ok=false means the token had a
// valid HMAC signature but is expired or its task is inactive/superseded (should return 401 without IP lockout).
func (g *Guard) verifyTaskToken(raw string) (Principal, bool, bool) {
	if !strings.HasPrefix(raw, "amt.") {
		return Principal{}, false, false
	}
	parts := strings.Split(raw, ".")
	var taskID, expStr, nonce, sig string
	var runGen int
	switch len(parts) {
	case 5:
		taskID, expStr, nonce, sig = parts[1], parts[2], parts[3], parts[4]
		if !reSafeTaskID.MatchString(taskID) {
			return Principal{}, false, false
		}
		if !g.VerifyDomain(DomainTaskTok, "ephem-task:"+taskID+":"+expStr+":"+nonce, sig, 32) {
			return Principal{}, false, false
		}
	case 6:
		taskID, expStr, nonce, sig = parts[1], parts[3], parts[4], parts[5]
		var err error
		runGen, err = strconv.Atoi(parts[2])
		if err != nil || runGen <= 0 || !reSafeTaskID.MatchString(taskID) {
			return Principal{}, false, false
		}
		if !g.VerifyDomain(DomainTaskTok, "ephem-task-v2:"+taskID+":"+parts[2]+":"+expStr+":"+nonce, sig, 32) {
			return Principal{}, false, false
		}
	default:
		return Principal{}, false, false
	}
	expUnix, err := strconv.ParseInt(expStr, 10, 64)
	if err != nil || time.Now().Unix() > expUnix {
		return Principal{}, false, true
	}
	if !g.checkTaskActive(taskID, runGen) {
		return Principal{}, false, true
	}
	return Principal{
		TokenID:      "ephem:" + taskID,
		Role:         config.RoleAntigravity,
		Label:        "ephemeral-task",
		ScopedTaskID: taskID,
		ScopedRunGen: runGen,
	}, true, true
}
