package probe

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Saved api.internetdata.io answers, read without a key. /myip answers in this shape for the caller's own address.
const (
	// The answer for 8.8.8.8.
	internetDataAnswer = `{"ip":"8.8.8.8","is_bogon":false,"is_tor":false,"is_relay":false,"is_anycast":true,` +
		`"location":{"continent":"NA","continent_name":"North America","country":"US",` +
		`"country_name":"United States","timezone":"America/Los_Angeles","currency_code":"USD",` +
		`"currency_name":"Dollar","currency_symbol":"$","flag_emoji":"🇺🇸",` +
		`"flag_unicode":"U+1F1FA U+1F1F8"},"tor":{},"relay":{},"asn":{"asn":15169,` +
		`"name":"Google LLC","domain":"google.com","prefix":"8.8.8.0/24","country":"US",` +
		`"rpki_status":"valid"},"hostname":"dns.google"}`
	// The answer for a private address (the address itself replaced by 10.0.0.1): is_bogon and an empty location.
	internetDataBogonAnswer = `{"ip":"10.0.0.1","is_bogon":true,"is_tor":false,"is_relay":false,"is_anycast":false,` +
		`"location":{"continent":"","continent_name":"","country":"","country_name":"",` +
		`"timezone":"","currency_code":"","currency_name":"","currency_symbol":"","flag_emoji":"",` +
		`"flag_unicode":""},"tor":{},"relay":{},"asn":{"asn":0,"name":"","domain":"","prefix":"",` +
		`"country":"","rpki_status":""},"hostname":""}`
)

func lookupInternetData(t *testing.T, status int, body string) (IPInfo, error) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	provider := ipLookupProvider{id: "internetdata", url: server.URL, parse: parseInternetData}
	info, _, err := provider.lookup(context.Background(), server.Client(), time.Second)
	return info, err
}

func TestInternetDataReadsIPAndCountryCode(t *testing.T) {
	info, err := lookupInternetData(t, http.StatusOK, internetDataAnswer)
	if err != nil {
		t.Fatal(err)
	}
	if info.IP != "8.8.8.8" || info.CountryCode != "US" {
		t.Fatalf("got %+v, want 8.8.8.8 in US", info)
	}
}

func TestInternetDataBogonHasNoCountry(t *testing.T) {
	info, err := lookupInternetData(t, http.StatusOK, internetDataBogonAnswer)
	if err != nil {
		t.Fatal(err)
	}
	if info.CountryCode != "" {
		t.Fatalf("country %q for a private address", info.CountryCode)
	}
}

func TestInternetDataFailsOnAnAnswerWithoutAnIP(t *testing.T) {
	if _, err := lookupInternetData(t, http.StatusTooManyRequests, `{"error":"rate limited"}`); err == nil {
		t.Fatal("a 429 without an IP read as an answer")
	}
	if _, err := lookupInternetData(t, http.StatusOK, `<html>`); err == nil {
		t.Fatal("a body that is not JSON read as an answer")
	}
}

func TestInternetDataIsOptInOnly(t *testing.T) {
	chosen := ipLookupChain("internetdata")
	if len(chosen) != 1 || chosen[0].id != "internetdata" || chosen[0].url != "https://api.internetdata.io/myip" {
		t.Fatalf("picking internetdata gave %+v", chosen)
	}
	for _, provider := range ipLookupChain("auto") {
		if provider.id == "internetdata" {
			t.Fatal("the automatic chain asks internetdata")
		}
	}
}
