package panel

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPostTrafficRequiresSuccessfulPanelResponse(t *testing.T) {
	for _, test := range []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "success", body: `{"ret":1,"data":"ok"}`},
		{name: "application failure", body: `{"ret":0,"data":"failed"}`, wantErr: true},
		{name: "malformed response", body: `not-json`, wantErr: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()

			client := New(server.URL, "test-key", time.Second)
			err := client.PostTraffic(context.Background(), 5, TrafficRequest{})
			if (err != nil) != test.wantErr {
				t.Fatalf("PostTraffic() error = %v, wantErr %v", err, test.wantErr)
			}
		})
	}
}
