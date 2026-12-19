package desktop

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"

	"github.com/mythologyli/zju-connect/hublicense"
)

type control struct {
	ctx            context.Context
	cancel         context.CancelFunc
	session        string
	encoder        *json.Encoder
	writeMu        sync.Mutex
	mu             sync.Mutex
	sequence       uint64
	pendingID      string
	pending        chan string
	pendingRefresh func() ([]byte, error)
	refreshing     bool
	dnsMu          sync.Mutex
	dnsHandler     dnsExchange
	dnsPending     map[string]context.CancelFunc
	dnsWG          sync.WaitGroup
	flowMu         sync.Mutex
	flowPending    map[string]*flowRequest
	flowSlots      chan struct{}
	license        *hublicense.Guard
}

func (c *control) emit(m Message) error {
	m.Version, m.Session = Version, c.session
	if b, err := json.Marshal(m); err != nil || len(b) >= MaxMessage {
		return errors.New("worker message exceeds size limit")
	}
	c.writeMu.Lock()
	err := c.encoder.Encode(m)
	c.writeMu.Unlock()
	if err != nil {
		c.cancel()
	}
	return err
}

func (c *control) ask(kind string, image []byte, refresh func() ([]byte, error)) (string, error) {
	if len(image) > 512<<10 {
		return "", errors.New("captcha image too large")
	}
	c.mu.Lock()
	c.sequence++
	id := strconv.FormatUint(c.sequence, 10)
	answer := make(chan string, 1)
	c.pendingID, c.pending, c.pendingRefresh, c.refreshing = id, answer, refresh, false
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.pendingID, c.pending, c.pendingRefresh, c.refreshing = "", nil, nil, false
		c.mu.Unlock()
	}()
	if err := c.emit(Message{Type: "challenge", ChallengeID: id, Kind: kind, Image: image}); err != nil {
		return "", err
	}
	select {
	case <-c.ctx.Done():
		return "", c.ctx.Err()
	case value := <-answer:
		return value, nil
	}
}

func (c *control) accept(m Message) bool {
	if m.Version != Version || m.Session != c.session {
		return false
	}
	if m.Type == "stop" {
		c.cancel()
		return false
	}
	if c.license != nil {
		switch m.Type {
		case "license_begin":
			return m.Config == nil && c.issueLicenseChallenge()
		case "license_grant":
			return c.acceptLicenseGrant(m)
		case "license_pause":
			c.license.Pause()
			return true
		}
	}
	if m.Type == "trim_memory" {
		go func() {
			runtime.GC()
			debug.FreeOSMemory()
			trimWorkingSet()
		}()
		return true
	}
	if m.Type == "dns_query" || m.Type == "dns_cancel" {
		return c.acceptDNS(m)
	}
	if m.Type == "flow_cancel" || m.Type == "flow_prepare" {
		return c.acceptFlow(m)
	}
	if m.Type == "captcha_refresh" {
		c.mu.Lock()
		if c.pending == nil || m.ChallengeID != c.pendingID || c.pendingRefresh == nil || c.refreshing {
			c.mu.Unlock()
			return true
		}
		refresh := c.pendingRefresh
		id := c.pendingID
		c.refreshing = true
		c.mu.Unlock()
		go func() {
			image, err := refresh()
			c.mu.Lock()
			if c.pending == nil || c.pendingID != id {
				c.mu.Unlock()
				return
			}
			c.refreshing = false
			c.mu.Unlock()
			if err != nil {
				_ = c.emit(Message{Type: "captcha_refreshed", ChallengeID: id, Error: "获取新验证码失败，请重试"})
				return
			}
			if len(image) == 0 || len(image) > 512<<10 {
				_ = c.emit(Message{Type: "captcha_refreshed", ChallengeID: id, Error: "网关返回的验证码图片无法显示"})
				return
			}
			_ = c.emit(Message{Type: "captcha_refreshed", ChallengeID: id, Image: image})
		}()
		return true
	}
	if m.Type != "answer" || len(m.Answer) > 1024 || strings.TrimSpace(m.Answer) == "" {
		return true
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending != nil && m.ChallengeID == c.pendingID {
		select {
		case c.pending <- strings.TrimSpace(m.Answer):
		default:
		}
		c.pendingID = "" // an answer can be consumed only once
		c.pendingRefresh = nil
	}
	return true
}

func (c *control) stopFlow() {
	c.flowMu.Lock()
	for _, request := range c.flowPending {
		request.cancel()
	}
	c.flowPending = nil
	c.flowMu.Unlock()
}

func scanMessages(r io.Reader) *bufio.Scanner {
	s := bufio.NewScanner(r)
	s.Buffer(make([]byte, 4096), MaxMessage)
	return s
}
