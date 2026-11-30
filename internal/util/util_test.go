package util

import (
	"context"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"

	"github.com/jessevdk/go-flags"
	log "github.com/sirupsen/logrus"
)

const (
	programName    = "dnsmonster"
	unknownVCS     = "unknown"
	iniServerName  = "from-ini"
	iniMaskSize6   = 64
	cliMaskSize4   = 24
	skippedDomain  = "skipped.example.com."
	allowedDomain  = "allowed.example.com."
	unlistedDomain = "unlisted.example.com."
)

// fatalExit is what the stubbed logrus exit function panics with, so a
// log.Fatal can be observed without ending the test binary.
type fatalExit struct{ code int }

// isolateFlags gives ProcessFlags a fresh parser and the given command line,
// and puts every global it writes back when the test ends.
func isolateFlags(t *testing.T, args ...string) {
	t.Helper()

	keepDomainFilters(t)

	savedParser, savedArgs := GlobalParser, os.Args
	savedHelp, savedMetric := helpOptions, globalMetricConfig

	logger := log.StandardLogger()
	savedLevel, savedFormatter := logger.GetLevel(), logger.Formatter
	savedCaller, savedExit := logger.ReportCaller, logger.ExitFunc

	t.Cleanup(func() {
		GlobalParser, os.Args = savedParser, savedArgs
		helpOptions, globalMetricConfig = savedHelp, savedMetric

		logger.SetLevel(savedLevel)
		logger.SetFormatter(savedFormatter)
		logger.SetReportCaller(savedCaller)
		logger.ExitFunc = savedExit
	})

	GlobalParser = flags.NewNamedParser(programName, flags.PassDoubleDash)
	os.Args = append([]string{programName}, args...)
	logger.ExitFunc = func(code int) { panic(fatalExit{code}) }
}

// runProcessFlags reports whether ProcessFlags ended in log.Fatal.
func runProcessFlags(t *testing.T) (fatal bool) {
	t.Helper()

	// stops the metrics goroutine ProcessFlags starts
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	defer func() {
		r := recover()
		if r == nil {
			return
		}
		if _, ok := r.(fatalExit); !ok {
			panic(r)
		}
		fatal = true
	}()

	ProcessFlags(ctx)

	return false
}

// vcsSetting reads a build setting the way the binary reports it.
func vcsSetting(key string) string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return unknownVCS
	}

	for _, setting := range info.Settings {
		if setting.Key == key {
			return setting.Value
		}
	}

	return unknownVCS
}

// --version prints these two values. They must come from the VCS stamp and
// fall back to "unknown" when the binary carries none, never to "".
func TestGetCommitInfo(t *testing.T) {
	tests := []struct {
		name string
		key  string
		get  func() string
	}{
		{"hash", "vcs.revision", GetCommitHash},
		{"date", "vcs.time", GetCommitDate},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tt.get()

			if got == "" {
				t.Error("got an empty value")
			}
			if want := vcsSetting(tt.key); got != want {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

// With no arguments every general flag must take its documented default.
func TestProcessFlagsDefaults(t *testing.T) {
	isolateFlags(t)

	if runProcessFlags(t) {
		t.Fatal("ProcessFlags() exited on an empty command line")
	}

	if GeneralFlags.MaskSize4 != 32 || GeneralFlags.MaskSize6 != 128 {
		t.Errorf("mask sizes = %d/%d, want 32/128", GeneralFlags.MaskSize4, GeneralFlags.MaskSize6)
	}
	if GeneralFlags.ServerName != "default" {
		t.Errorf("ServerName = %q, want default", GeneralFlags.ServerName)
	}
	if GeneralFlags.ResultChannelSize != 100000 {
		t.Errorf("ResultChannelSize = %d, want 100000", GeneralFlags.ResultChannelSize)
	}
	if log.GetLevel() != log.InfoLevel {
		t.Errorf("log level = %v, want info", log.GetLevel())
	}
	if _, ok := log.StandardLogger().Formatter.(*log.TextFormatter); !ok {
		t.Errorf("formatter = %T, want text", log.StandardLogger().Formatter)
	}
}

// Checks the documented priority: a flag beats the config file, and the
// config file beats the default.
func TestProcessFlagsConfigFile(t *testing.T) {
	const ini = "[general]\nservername = " + iniServerName + "\nmasksize4 = 8\nmasksize6 = 64\n"

	config := filepath.Join(t.TempDir(), "dnsmonster.ini")
	if err := os.WriteFile(config, []byte(ini), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}

	isolateFlags(t, "--config="+config, "--masksize4=24")

	if runProcessFlags(t) {
		t.Fatal("ProcessFlags() exited on a valid config file")
	}

	if GeneralFlags.ServerName != iniServerName {
		t.Errorf("ServerName = %q, want %q from the config file", GeneralFlags.ServerName, iniServerName)
	}
	if GeneralFlags.MaskSize6 != iniMaskSize6 {
		t.Errorf("MaskSize6 = %d, want %d from the config file", GeneralFlags.MaskSize6, iniMaskSize6)
	}
	if GeneralFlags.MaskSize4 != cliMaskSize4 {
		t.Errorf("MaskSize4 = %d, want %d from the command line", GeneralFlags.MaskSize4, cliMaskSize4)
	}
}

// --loglevel and --logformat must reach logrus, since they are the only
// way an operator controls verbosity.
func TestProcessFlagsLogging(t *testing.T) {
	tests := []struct {
		level      string
		wantLevel  log.Level
		wantCaller bool
	}{
		{"0", log.PanicLevel, false},
		{"1", log.ErrorLevel, false},
		{"2", log.WarnLevel, false},
		{"3", log.InfoLevel, false},
		{"4", log.DebugLevel, true},
	}

	for _, tt := range tests {
		t.Run("level "+tt.level, func(t *testing.T) {
			isolateFlags(t, "--loglevel="+tt.level, "--logformat=json")
			log.SetReportCaller(false)

			if runProcessFlags(t) {
				t.Fatal("ProcessFlags() exited on valid logging flags")
			}

			if log.GetLevel() != tt.wantLevel {
				t.Errorf("log level = %v, want %v", log.GetLevel(), tt.wantLevel)
			}
			if log.StandardLogger().ReportCaller != tt.wantCaller {
				t.Errorf("ReportCaller = %v, want %v", log.StandardLogger().ReportCaller, tt.wantCaller)
			}
			if _, ok := log.StandardLogger().Formatter.(*log.JSONFormatter); !ok {
				t.Errorf("formatter = %T, want JSON", log.StandardLogger().Formatter)
			}
		})
	}
}

// Domain files named on the command line must be loaded before capture
// starts, or the first packets bypass the filters.
func TestProcessFlagsDomainFiles(t *testing.T) {
	skipFile := writeDomainList(t, skippedDomain+",fqdn")
	allowFile := writeDomainList(t, allowedDomain+",fqdn")

	isolateFlags(t, "--skipdomainsfile="+skipFile, "--allowdomainsfile="+allowFile)

	if runProcessFlags(t) {
		t.Fatal("ProcessFlags() exited on valid domain files")
	}

	if !CheckIfWeSkip(outputSkip, skippedDomain) {
		t.Errorf("%s is not skipped", skippedDomain)
	}
	if CheckIfWeSkip(outputSkip, unlistedDomain) {
		t.Errorf("%s is skipped without being listed", unlistedDomain)
	}
	if CheckIfWeSkip(outputAllow, allowedDomain) {
		t.Errorf("%s is not allowed", allowedDomain)
	}
	if !CheckIfWeSkip(outputAllow, unlistedDomain) {
		t.Errorf("%s is allowed without being listed", unlistedDomain)
	}
}

// Values that would corrupt IP masking or batching must stop startup, and
// the boundary values next to them must not.
func TestProcessFlagsValidation(t *testing.T) {
	tests := []struct {
		name      string
		arg       string
		wantFatal bool
	}{
		{"masksize4 lower bound", "--masksize4=0", false},
		{"masksize4 upper bound", "--masksize4=32", false},
		{"masksize4 too large", "--masksize4=33", true},
		{"masksize4 negative", "--masksize4=-1", true},
		{"masksize6 upper bound", "--masksize6=128", false},
		{"masksize6 too large", "--masksize6=129", true},
		{"masksize6 negative", "--masksize6=-1", true},
		{"packetlimit zero", "--packetlimit=0", false},
		{"packetlimit negative", "--packetlimit=-1", true},
		{"unknown flag", "--nosuchflag", true},
		{"unknown log level", "--loglevel=9", true},
		{"unknown metric endpoint", "--metricendpointtype=carbon", true},
		{"statsd without agent", "--metricendpointtype=statsd", true},
		{"missing config file", "--config=/nonexistent/dnsmonster.ini", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isolateFlags(t, tt.arg)

			if got := runProcessFlags(t); got != tt.wantFatal {
				t.Errorf("ProcessFlags() with %s: fatal = %v, want %v", tt.arg, got, tt.wantFatal)
			}
		})
	}
}
