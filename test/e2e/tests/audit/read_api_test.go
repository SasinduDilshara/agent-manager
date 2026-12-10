// Copyright (c) 2026, Choreo Labs LLC. (https://choreolabs.com).
//
// Choreo Labs LLC licenses this file to you under the Apache License,
// Version 2.0 (the "License"); you may not use this file except
// in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing,
// software distributed under the License is distributed on an
// "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
// KIND, either express or implied.  See the License for the
// specific language governing permissions and limitations
// under the License.

package audit

import (
	"net/http"
	"net/url"
	"sort"
	"time"

	"github.com/google/uuid"
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"

	"github.com/wso2/agent-manager/test/e2e/framework"
)

var _ = Describe("The audit trail's read API", Label("audit"), func() {
	It("answers 401 without a token and 403 without audit:read, and records the refusal", func(ctx SpecContext) {
		resp, err := http.Get(Cfg.AMPBaseURL + framework.AuditPath(url.Values{"limit": {"1"}}))
		Expect(err).NotTo(HaveOccurred())
		_ = resp.Body.Close()
		Expect(resp.StatusCode).To(Equal(http.StatusUnauthorized))

		token, err := framework.FetchTokenWithScopes(ctx, Cfg, framework.ScopesExcept("amp:audit:read"))
		Expect(err).NotTo(HaveOccurred())
		start := time.Now()
		status, body := framework.Send(Default, framework.NewAMPClientWithToken(Cfg, token), http.MethodGet,
			framework.AuditPath(url.Values{"limit": {"1"}}), nil)
		Expect(status).To(Equal(http.StatusForbidden), string(body))

		e := framework.AwaitAuditEvent(Client, framework.AuditQuery(start, "outcome", "DENIED"), controlPlaneWait,
			"authz:deny for audit:read", func(e framework.AuditEvent) bool {
				return e.Action == "authz:deny" && e.Details()["missingScope"] == "amp:audit:read"
			})
		Expect(e.Status()).To(Equal(http.StatusForbidden))
		framework.ExpectNoSecret(e, token)
	})

	DescribeTable("refuses a bad query with 400",
		func(q url.Values) {
			status, body := framework.Send(Default, Client, http.MethodGet, framework.AuditPath(q), nil)
			Expect(status).To(Equal(http.StatusBadRequest), "%s: %s", q.Encode(), body)
		},
		Entry("a limit of 0", url.Values{"limit": {"0"}}),
		Entry("a limit above 200", url.Values{"limit": {"201"}}),
		Entry("an unknown category", url.Values{"category": {"NOPE"}}),
		Entry("an unknown outcome", url.Values{"outcome": {"NOPE"}}),
		Entry("an unknown sort", url.Values{"sort": {"sideways"}}),
		Entry("a cursor that is not one", url.Values{"cursor": {"not-a-cursor"}}),
		Entry("a start after the end", url.Values{
			"startTime": {time.Now().Add(-time.Hour).UTC().Format(time.RFC3339)},
			"endTime":   {time.Now().Add(-2 * time.Hour).UTC().Format(time.RFC3339)},
		}),
		Entry("a start older than the trail keeps", url.Values{
			"startTime": {time.Now().AddDate(0, 0, -400).UTC().Format(time.RFC3339)},
		}),
	)

	It("filters by outcome and search, counts what matched, and pages without gaps or repeats", func() {
		// Five refused updates of a project that does not exist: five FAILED
		// records naming it, by the path, and nothing else names it.
		project := framework.E2EProjectPrefix + "aud-pg-" + uuid.NewString()[:8]
		start := time.Now()
		for i := 0; i < 5; i++ {
			status, body := framework.Send(Default, Client, http.MethodPut, framework.Projects("/%s", project),
				framework.NewProjectDocument(project, "Paging", ""))
			Expect(status).To(Equal(http.StatusNotFound), string(body))
		}
		q := framework.AuditQuery(start, "search", project, "outcome", "FAILED")

		Eventually(func(g Gomega) {
			all := framework.ListAuditEvents(g, Client, q)
			g.Expect(all.Events).To(HaveLen(5))
		}).WithTimeout(controlPlaneWait).WithPolling(time.Second).Should(Succeed())

		all := framework.ListAuditEvents(Default, Client, q)
		Expect(all.Total).To(BeNumerically("==", 5))
		Expect(all.TotalRelation).To(Equal("eq"))
		Expect(all.CategoryCounts).To(HaveKeyWithValue("OPERATIONAL", BeNumerically("==", 5)))
		Expect(all.NextCursor).To(BeNil())
		for _, e := range all.Events {
			Expect(e.Action).To(Equal("project:update"))
			Expect(e.Outcome).To(Equal("FAILED"))
			Expect(e.Status()).To(Equal(http.StatusNotFound))
			Expect(e.Resource.Type).To(Equal("project"))
			Expect(e.Resource.ID).To(Equal(project))
			Expect(e.Resource.Name).To(Equal(project))
			Expect(e.Project).To(Equal(project))
		}
		Expect(sort.SliceIsSorted(all.Events, func(i, j int) bool {
			return all.Events[i].Timestamp.After(all.Events[j].Timestamp)
		})).To(BeTrue(), "newest first by default")

		// Two at a time: three pages, the same five, in the same order.
		paged := pageAll(q, "2")
		Expect(ids(paged)).To(Equal(ids(all.Events)))

		// Oldest first is the same five in reverse.
		q.Set("sort", "asc")
		asc := pageAll(q, "2")
		Expect(ids(asc)).To(Equal(reversed(ids(all.Events))))

		// Another outcome matches none of them.
		q.Del("sort")
		q.Set("outcome", "SUCCESS")
		Expect(framework.ListAuditEvents(Default, Client, q).Events).To(BeEmpty())
	})
})

// pageAll reads every page of q, limit records at a time.
func pageAll(q url.Values, limit string) []framework.AuditEvent {
	page := url.Values{}
	for k, v := range q {
		page[k] = v
	}
	page.Set("limit", limit)
	var out []framework.AuditEvent
	for i := 0; i < 20; i++ {
		list := framework.ListAuditEvents(Default, Client, page)
		out = append(out, list.Events...)
		if list.NextCursor == nil {
			return out
		}
		page.Set("cursor", *list.NextCursor)
	}
	Fail("more than 20 pages")
	return nil
}

func ids(es []framework.AuditEvent) []string {
	out := make([]string, len(es))
	for i, e := range es {
		out[i] = e.ID
	}
	return out
}

func reversed(s []string) []string {
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}
