package scanner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Fendix-app/Fendix/go/internal/models"
)

// A UTF-8 byte-order mark is three bytes (EF BB BF) that some editors and
// exporters, mostly on Windows, write at the start of a text file. It is not
// part of the document. The JSON decoder refuses it ("invalid character
// '\ufeff' looking for beginning of value" with Go 1.27.5, "'ï'" with Go
// 1.26.6), so an OpenAPI document that began with one was read as broken:
// the scan went on without it and none of its endpoints were scanned. The
// tests below compare results, never the decoder's wording.

const specBOM = "\xEF\xBB\xBF"

const bomSpecJSON = `{"openapi": "3.0.3", "info": {"title": "Mini", "version": "1.0"},
 "servers": [{"url": "https://api.example.test"}],
 "paths": {
  "/orders": {"get": {"summary": "List"}, "post": {"summary": "Create"}},
  "/orders/{id}": {"get": {"summary": "Get", "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}]}}
 }}`

const bomSpecYAML = `openapi: "3.0.3"
info:
  title: Mini
  version: "1.0"
servers:
  - url: https://api.example.test
paths:
  /orders:
    get:
      summary: List
    post:
      summary: Create
  /orders/{id}:
    get:
      summary: Get
      parameters:
        - name: id
          in: path
          required: true
          schema:
            type: integer
`

// bomEndpointList is what a spec yields, in a form two runs can be compared by.
func bomEndpointList(endpoints []Endpoint) string {
	var out []string
	for _, e := range endpoints {
		out = append(out, fmt.Sprintf("%s %s %s params=%v", e.Method, e.Path, e.FullURL, e.Params))
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

const bomWantEndpoints = 3

// TestFromSpec_FileWithByteOrderMark: a JSON or YAML file gives the same
// endpoints with the mark as without it.
func TestFromSpec_FileWithByteOrderMark(t *testing.T) {
	for _, c := range []struct {
		name, file, body string
	}{
		{"JSON", "openapi.json", bomSpecJSON},
		{"YAML", "openapi.yaml", bomSpecYAML},
		{"YAML with the .yml suffix", "openapi.yml", bomSpecYAML},
		// A file with neither suffix is read as YAML, which also reads JSON.
		{"JSON without a suffix", "openapi", bomSpecJSON},
	} {
		t.Run(c.name, func(t *testing.T) {
			var lists []string
			for _, mark := range []string{"", specBOM} {
				path := filepath.Join(t.TempDir(), c.file)
				if err := os.WriteFile(path, []byte(mark+c.body), 0o600); err != nil {
					t.Fatal(err)
				}
				crawler := NewCrawler(&models.ScanConfig{SpecPath: path, Timeout: 10})
				endpoints, err := crawler.fromSpec(context.Background())
				if err != nil {
					t.Fatalf("fromSpec, mark=%t: %v", mark != "", err)
				}
				if len(endpoints) != bomWantEndpoints {
					t.Fatalf("mark=%t: %d endpoints, want %d: %+v", mark != "", len(endpoints), bomWantEndpoints, endpoints)
				}
				lists = append(lists, bomEndpointList(endpoints))
			}
			if lists[0] != lists[1] {
				t.Errorf("the mark changed what the spec yields:\nwithout:\n%s\nwith:\n%s", lists[0], lists[1])
			}
		})
	}
}

// TestFromSpec_URLWithByteOrderMark: the same for a document fetched from a
// URL, for each way its format is recognised: the URL's suffix, the
// Content-Type, and the first byte of the body when neither says.
func TestFromSpec_URLWithByteOrderMark(t *testing.T) {
	serve := func(mark string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/openapi.json":
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write([]byte(mark + bomSpecJSON))
			case "/json-by-content-type":
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				_, _ = w.Write([]byte(mark + bomSpecJSON))
			case "/json-by-first-byte":
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte(mark + bomSpecJSON))
			case "/openapi.yaml":
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write([]byte(mark + bomSpecYAML))
			case "/yaml-by-content-type":
				w.Header().Set("Content-Type", "application/yaml")
				_, _ = w.Write([]byte(mark + bomSpecYAML))
			case "/yaml-by-first-byte":
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte(mark + bomSpecYAML))
			default:
				http.NotFound(w, r)
			}
		}))
	}
	plain, marked := serve(""), serve(specBOM)
	defer plain.Close()
	defer marked.Close()

	for _, path := range []string{
		"/openapi.json", "/json-by-content-type", "/json-by-first-byte",
		"/openapi.yaml", "/yaml-by-content-type", "/yaml-by-first-byte",
	} {
		t.Run(path, func(t *testing.T) {
			var lists []string
			for _, srv := range []*httptest.Server{plain, marked} {
				crawler := NewCrawler(&models.ScanConfig{SpecPath: srv.URL + path, Timeout: 5, AllowPrivate: true})
				endpoints, err := crawler.fromSpec(context.Background())
				if err != nil {
					t.Fatalf("fromSpec, mark=%t: %v", srv == marked, err)
				}
				if len(endpoints) != bomWantEndpoints {
					t.Fatalf("mark=%t: %d endpoints, want %d: %+v", srv == marked, len(endpoints), bomWantEndpoints, endpoints)
				}
				lists = append(lists, bomEndpointList(endpoints))
			}
			if lists[0] != lists[1] {
				t.Errorf("the mark changed what the spec yields:\nwithout:\n%s\nwith:\n%s", lists[0], lists[1])
			}
		})
	}
}

// TestLoadSpec_ByteOrderMarkIsNotPartOfTheDocument pins where the mark is
// dropped: as the document is read, before its format is decided, so the
// first-byte check sees "{" and not the mark. Only one mark at the very
// start is dropped; the bytes after it are returned as they are.
func TestLoadSpec_ByteOrderMarkIsNotPartOfTheDocument(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	crawler := NewCrawler(&models.ScanConfig{Timeout: 10})

	for _, c := range []struct {
		name, content, want string
		wantJSON            bool
	}{
		{"marked.json", specBOM + bomSpecJSON, bomSpecJSON, true},
		{"plain.json", bomSpecJSON, bomSpecJSON, true},
		{"marked.yaml", specBOM + bomSpecYAML, bomSpecYAML, false},
		{"plain.yaml", bomSpecYAML, bomSpecYAML, false},
		{"only-the-mark.json", specBOM, "", true},
		{"two-marks.json", specBOM + specBOM + "{}", specBOM + "{}", true},
		{"mark-later.json", "{}" + specBOM, "{}" + specBOM, true},
		{"empty.json", "", "", true},
	} {
		data, isJSON, err := crawler.loadSpec(context.Background(), write(c.name, c.content))
		if err != nil {
			t.Errorf("%s: loadSpec: %v", c.name, err)
			continue
		}
		if string(data) != c.want {
			t.Errorf("%s: loadSpec returned %q, want %q", c.name, data, c.want)
		}
		if isJSON != c.wantJSON {
			t.Errorf("%s: isJSON = %t, want %t", c.name, isJSON, c.wantJSON)
		}
	}

	// A URL with no suffix and no telling Content-Type is JSON when its first
	// byte says so. The mark used to hide that byte.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = fmt.Fprint(w, specBOM+bomSpecJSON)
	}))
	defer srv.Close()
	fetcher := NewCrawler(&models.ScanConfig{Timeout: 5, AllowPrivate: true})
	data, isJSON, err := fetcher.loadSpec(context.Background(), srv.URL+"/spec")
	if err != nil {
		t.Fatalf("loadSpec(URL): %v", err)
	}
	if string(data) != bomSpecJSON {
		t.Errorf("loadSpec(URL) returned a body that starts with %q, want the document without the mark", string(data[:min(len(data), 8)]))
	}
	if !isJSON {
		t.Errorf("loadSpec(URL): a marked JSON document with no suffix and a text/plain Content-Type was not recognised as JSON")
	}
}
