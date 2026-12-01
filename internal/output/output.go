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

// Package output registers different output methods for dnsmonster.
// each output will register itself by running the init function.
// in the main package, if the output type is zero, the output will automatically
// be de-registered from dispatch. each output can provide its own specific flags
// and also benefit from generalflags using the `util` package
package output

import (
	"net/http"
	"time"

	"github.com/mosajjal/dnsmonster/internal/util"
)

// newOutputChannel builds the queue between the dispatcher and one output.
// Call it from Initialize, never from init(): flags are not parsed at import
// time, so --resultChannelSize still reads 0 there and the queue comes out
// unbuffered. The dispatcher never blocks on a full queue, so an unbuffered
// one drops every result that arrives while the worker is busy.
func newOutputChannel() chan util.DNSResult {
	return make(chan util.DNSResult, util.GeneralFlags.ResultChannelSize)
}

// httpSendTimeout bounds one batch upload. Without it an endpoint that accepts
// the connection and then stalls blocks its worker for good.
const httpSendTimeout = 30 * time.Second

// httpClient is shared by the outputs that POST batches without a proxy.
var httpClient = &http.Client{Timeout: httpSendTimeout}

// skipsResult reports whether the skip and allow lists filter out a result.
// It is for outputs that emit one record per result, not one per question.
func skipsResult(outputType uint, data util.DNSResult) bool {
	for _, dnsQuery := range data.DNS.Question {
		if util.CheckIfWeSkip(outputType, dnsQuery.Name) {
			return true
		}
	}
	return false
}

// vim: foldmethod=marker
