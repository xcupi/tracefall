package main

import (
	"log/slog"
	"os"
	"runtime"
	"strconv"

	"tracefall/internal/api"
)

// serverCapacity is how much expensive work the server does at once. Memory is
// bounded by these numbers instead of by how many requests arrive.
type serverCapacity struct {
	// Imports is how many evidence imports run at once. An import holds every
	// event of the files it parses until they are saved.
	Imports int
	// HeavyOps is how many report builds or analyses run at once.
	HeavyOps int
	// ParserWorkers is how many parser worker processes run at once, across
	// all imports. Each may use up to the worker memory limit.
	ParserWorkers int
}

// serverCapacityFromEnv reads the limits. A value that is not a positive number
// is ignored, not trusted: the default is the safe side.
func serverCapacityFromEnv() serverCapacity {
	return serverCapacityFromLookup(os.Getenv)
}

func serverCapacityFromLookup(getenv func(string) string) serverCapacity {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	c := serverCapacity{Imports: api.DefaultImports, HeavyOps: api.DefaultHeavyOps}
	if v := positiveEnvLookup(getenv, "TRACEFALL_MAX_IMPORTS"); v > 0 {
		c.Imports = v
	}
	if v := positiveEnvLookup(getenv, "TRACEFALL_MAX_HEAVY_OPS"); v > 0 {
		c.HeavyOps = v
	}
	// Allow up to min(NumCPU, 4) concurrent isolated parser workers for small
	// ordinary files (<= 4 MiB) while large/streaming files remain serialized
	// per import; TRACEFALL_PARSER_CONCURRENCY overrides the default.
	defWorkers := runtime.NumCPU()
	if defWorkers > 4 {
		defWorkers = 4
	}
	if defWorkers < c.Imports {
		defWorkers = c.Imports
	}
	c.ParserWorkers = defWorkers
	if v := positiveEnvLookup(getenv, "TRACEFALL_PARSER_CONCURRENCY"); v > 0 {
		c.ParserWorkers = v
	}
	return c
}

func positiveEnvLookup(getenv func(string) string, name string) int {
	n, err := strconv.Atoi(getenv(name))
	if err != nil || n < 1 {
		return 0
	}
	return n
}

func (c serverCapacity) apply(svc *api.Service, logger *slog.Logger) {
	svc.SetImportLimit(c.Imports)
	svc.SetHeavyLimit(c.HeavyOps)
	svc.SetParserWorkers(c.ParserWorkers)
	logger.Info("server capacity",
		"max_imports", c.Imports, "max_report_or_analysis", c.HeavyOps, "max_parser_workers", c.ParserWorkers)
}
