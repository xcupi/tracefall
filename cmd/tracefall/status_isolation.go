package main

import (
	"tracefall/internal/config"
	"tracefall/internal/store"
)

// Called only during controlled startup, before workers or HTTP serving.
// There is deliberately no runtime toggle and no fallback on opt-in failure.
func openConfiguredStore(cfg config.Config) (*store.Store, error) {
	if cfg.StatusReadIsolation {
		return store.OpenStatusIsolated(cfg.DBPath)
	}
	return store.Open(cfg.DBPath)
}

// Unlike legacy permission preparation, isolated startup must let the store
// create the new file itself: a pre-created empty file is indistinguishable
// from an existing rollback database and is correctly refused. New files are
// created 0600 by OpenStatusIsolated. The operator must provision the absolute
// parent directory and have exclusive ownership before opting in.
func prepareConfiguredStore(cfg config.Config) (*store.Store, error) {
	if !cfg.StatusReadIsolation {
		if err := lockDownStorage(cfg.DataDir, cfg.DBPath); err != nil {
			return nil, err
		}
		return openConfiguredStore(cfg)
	}
	s, err := openConfiguredStore(cfg)
	if err != nil {
		return nil, err
	}
	if err = lockDownStorage(cfg.DataDir, cfg.DBPath); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}
