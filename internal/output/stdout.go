/* {{{ Copyright (C) 2022 Ali Mosajjal
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>. }}} */

package output

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	"github.com/mosajjal/dnsmonster/internal/util"
	metrics "github.com/rcrowley/go-metrics"
	log "github.com/sirupsen/logrus"
)

type stdoutConfig struct {
	StdoutOutputType        uint   `long:"stdoutoutputtype"            ini-name:"stdoutoutputtype"            env:"DNSMONSTER_STDOUTOUTPUTTYPE"            default:"0"                                                       description:"What should be written to stdout. options:\n;\t0: Disable Output\n;\t1: Enable Output without any filters\n;\t2: Enable Output and apply skipdomains logic\n;\t3: Enable Output and apply allowdomains logic\n;\t4: Enable Output and apply both skip and allow domains logic"        choice:"0" choice:"1" choice:"2" choice:"3" choice:"4"`
	StdoutOutputFormat      string `long:"stdoutoutputformat"          ini-name:"stdoutoutputformat"          env:"DNSMONSTER_STDOUTOUTPUTFORMAT"          default:"json"                                                    description:"Output format for stdout. options:json,csv, csv_no_header, gotemplate. note that the csv splits the datetime format into multiple fields"                                                                                                                                             choice:"json" choice:"csv" choice:"csv_no_header" choice:"gotemplate" choice:"json-ocsf"`
	StdoutOutputGoTemplate  string `long:"stdoutoutputgotemplate"      ini-name:"stdoutoutputgotemplate"      env:"DNSMONSTER_STDOUTOUTPUTGOTEMPLATE"      default:"{{.}}"                                                   description:"Go Template to format the output as needed"`
	StdoutOutputWorkerCount uint   `long:"stdoutoutputworkercount"     ini-name:"stdoutoutputworkercount"     env:"DNSMONSTER_STDOUTOUTPUTWORKERCOUNT"     default:"8"                                                       description:"Number of workers"`
	outputChannel           chan util.DNSResult
	closeChannel            chan bool
	outputMarshaller        util.OutputMarshaller
}

func init() {
	c := stdoutConfig{}
	if _, err := util.GlobalParser.AddGroup("stdout_output", "Stdout Output", &c); err != nil {
		log.Fatalf("error adding output Module")
	}
	util.GlobalDispatchList = append(util.GlobalDispatchList, &c)
}

// initialize function should not block. otherwise the dispatcher will get stuck
func (stdConfig *stdoutConfig) Initialize(ctx context.Context) error {
	var err error
	var header string
	stdConfig.outputMarshaller, header, err = util.OutputFormatToMarshaller(stdConfig.StdoutOutputFormat, stdConfig.StdoutOutputGoTemplate)
	if err != nil {
		log.Warnf("Could not initialize output marshaller, removing output: %s", err)
		return err
	}

	// print header to stdout
	if header != "" {
		fmt.Println(header)
	}

	if stdConfig.StdoutOutputType > 0 && stdConfig.StdoutOutputType < 5 {
		log.Info("Creating Stdout Output Channel")
		stdConfig.outputChannel = newOutputChannel()
		stdConfig.closeChannel = make(chan bool)
		go stdConfig.Output(ctx)
	} else {
		// we will catch this error in the dispatch loop and remove any output from the registry if they don't have the correct output type
		return errors.New("no output")
	}
	return err
}

func (stdConfig stdoutConfig) Close() {
	// todo: implement this
	<-stdConfig.closeChannel
}

func (stdConfig stdoutConfig) OutputChannel() chan util.DNSResult {
	return stdConfig.outputChannel
}

func (stdConfig stdoutConfig) stdoutOutputWorker(ctx context.Context) {
	stdoutSentToOutput := metrics.GetOrRegisterCounter("stdoutSentToOutput", metrics.DefaultRegistry)
	stdoutSkipped := metrics.GetOrRegisterCounter("stdoutSkipped", metrics.DefaultRegistry)
	for {
		select {
		case data := <-stdConfig.outputChannel:
			for _, dnsQuery := range data.DNS.Question {

				if util.CheckIfWeSkip(stdConfig.StdoutOutputType, dnsQuery.Name) {
					stdoutSkipped.Inc(1)
					continue
				}
				stdoutSentToOutput.Inc(1)
				// one write per record, or the workers interleave their lines
				record := append(stdConfig.outputMarshaller.Marshal(data), '\n')
				if _, err := os.Stdout.Write(record); err != nil {
					log.Debugf("Error writing to stdout: %v", err)
				}
			}
		case <-ctx.Done():
			return
		}
	}

}

func (stdConfig stdoutConfig) Output(ctx context.Context) {
	defer close(stdConfig.closeChannel)
	var wg sync.WaitGroup
	for i := 0; i < util.SafeUintToInt(stdConfig.StdoutOutputWorkerCount); i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			stdConfig.stdoutOutputWorker(ctx)
		}()
	}
	wg.Wait()
}

// This will allow an instance to be spawned at import time
// var _ = stdoutConfig{}.initializeFlags()
// vim: foldmethod=marker
