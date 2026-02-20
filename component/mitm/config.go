package mitm

import (
	"errors"
	"sync/atomic"
	"time"
)

type Config struct {
	Enable          bool     `json:"enable"`
	CACertPEM       string   `json:"ca-cert"`
	CAKeyPEM        string   `json:"ca-key"`
	Domains         []string `json:"domains"`
	CaptureMaxBytes int      `json:"capture-max-bytes"`
	StoreSize       int      `json:"store-size"`
	SkipVerify      bool     `json:"skip-verify"`
	ScriptEnable    bool     `json:"script-enable"`
	ScriptURL       string   `json:"script-url"`
	ScriptToken     string   `json:"script-token"`
	ScriptTimeoutMs int      `json:"script-timeout-ms"`
}

type runtimeConfig struct {
	Config
	signer  *caSigner
	matcher domainMatcher
	store   *flowStore
	script  *scriptClient
}

var globalCfg atomic.Pointer[runtimeConfig]

func Enabled() bool {
	cfg := globalCfg.Load()
	return cfg != nil && cfg.Enable && cfg.signer != nil && cfg.matcher != nil
}

func GetConfig() (Config, bool) {
	cfg := globalCfg.Load()
	if cfg == nil {
		return Config{}, false
	}
	return cfg.Config, true
}

func SetConfig(cfg Config) error {
	if !cfg.Enable {
		globalCfg.Store(&runtimeConfig{Config: cfg})
		return nil
	}
	if len(cfg.Domains) == 0 {
		return errors.New("mitm enabled but domains is empty")
	}

	if cfg.CaptureMaxBytes <= 0 {
		cfg.CaptureMaxBytes = 64 * 1024
	}
	if cfg.StoreSize <= 0 {
		cfg.StoreSize = 200
	}
	if cfg.ScriptTimeoutMs <= 0 {
		cfg.ScriptTimeoutMs = 500
	}

	signer, err := newCASigner(cfg.CACertPEM, cfg.CAKeyPEM)
	if err != nil {
		return err
	}
	matcher := newDomainMatcher(cfg.Domains)
	if matcher == nil {
		return errors.New("domains matcher is empty")
	}

	var sc *scriptClient
	if cfg.ScriptEnable && cfg.ScriptURL != "" {
		sc = newScriptClient(cfg.ScriptURL, cfg.ScriptToken, time.Duration(cfg.ScriptTimeoutMs)*time.Millisecond)
	}

	rc := &runtimeConfig{
		Config:  cfg,
		signer:  signer,
		matcher: matcher,
		store:   newFlowStore(cfg.StoreSize),
		script:  sc,
	}
	globalCfg.Store(rc)
	return nil
}

func MatchDomain(host string) bool {
	cfg := globalCfg.Load()
	if cfg == nil || !cfg.Enable || cfg.matcher == nil {
		return false
	}
	return cfg.matcher.Match(host)
}

func Store() *flowStore {
	cfg := globalCfg.Load()
	if cfg == nil {
		return nil
	}
	return cfg.store
}

func Signer() *caSigner {
	cfg := globalCfg.Load()
	if cfg == nil {
		return nil
	}
	return cfg.signer
}
