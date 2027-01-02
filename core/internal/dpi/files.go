package dpi

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// The state of the sources when this version was built; an update keeps a newer one beside it.
//
//go:embed assets/sources.zip
var bundledSources []byte

const (
	sourcesName = "sources.zip"
	flowsealURL = "https://codeload.github.com/Flowseal/zapret-discord-youtube/tar.gz/refs/heads/main"
	byeListURL  = "https://raw.githubusercontent.com/romanvht/ByeByeDPI/master/app/src/main/assets/proxytest_strategies.list"
	domainsURL  = "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt"

	maxSourceFile = 4 << 20
	maxSources    = 16 << 20
)

// files are the strategies, lists and fakes of the sources: strategies/<name>.bat, lists/<name>, bin/<name>, byedpi.list, telegram.txt, version.
type files struct {
	archive *zip.Reader
	updated time.Time // zero for the bundled ones
}

func openBundled() files {
	archive, err := zip.NewReader(bytes.NewReader(bundledSources), int64(len(bundledSources)))
	if err != nil {
		panic(err)
	}
	return files{archive: archive}
}

func openFiles(dir string) files {
	if dir != "" {
		name := filepath.Join(dir, sourcesName)
		if info, err := os.Stat(name); err == nil && info.Size() < maxSources {
			if content, err := os.ReadFile(name); err == nil {
				if archive, err := zip.NewReader(bytes.NewReader(content), int64(len(content))); err == nil {
					return files{archive: archive, updated: info.ModTime()}
				}
			}
		}
	}
	return openBundled()
}

func (f files) read(name string) ([]byte, error) {
	for _, entry := range f.archive.File {
		if entry.Name != name {
			continue
		}
		reader, err := entry.Open()
		if err != nil {
			return nil, err
		}
		defer reader.Close()
		return io.ReadAll(io.LimitReader(reader, maxSourceFile))
	}
	return nil, errors.New("there is no such file among the strategies: " + name)
}

func (f files) names(folder string) []string {
	var names []string
	for _, entry := range f.archive.File {
		if name, ok := strings.CutPrefix(entry.Name, folder+"/"); ok && name != "" {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	return names
}

// baseName is the last part of a path written for Windows or Unix, or with a placeholder of a .bat in front.
func baseName(name string) string {
	name = strings.ReplaceAll(strings.Trim(name, `"`), `\`, "/")
	if at := strings.LastIndexByte(name, '%'); at >= 0 {
		name = name[at+1:]
	}
	return path.Base(name)
}

func (f files) list(name string) (string, error) {
	content, err := f.read("lists/" + baseName(name))
	return string(content), err
}

func (f files) blobFile(name string) ([]byte, error) { return f.read("bin/" + baseName(name)) }

var blobLine = regexp.MustCompile(`(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*"([A-Za-z0-9_.-]+\.bin)"`)

// blobs are the short names the strategies call the fakes by.
func (f files) blobs() map[string]string {
	table, _ := f.read("blobs.lua")
	names := make(map[string]string)
	for _, match := range blobLine.FindAllStringSubmatch(string(table), -1) {
		names[match[1]] = match[2]
	}
	return names
}

func (f files) version() string {
	content, _ := f.read("version")
	return strings.TrimSpace(string(content))
}

func download(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("User-Agent", "curl/8")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("the server answered %s", response.Status)
	}
	content, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err == nil && int64(len(content)) > limit {
		err = errors.New("the file is too large")
	}
	return content, err
}

// collect picks the data out of Flowseal's repository; the programs and scripts in it are never kept.
func collect(archive io.Reader) (map[string][]byte, error) {
	unpacked, err := gzip.NewReader(archive)
	if err != nil {
		return nil, err
	}
	out := make(map[string][]byte)
	total := 0
	for reader := tar.NewReader(unpacked); ; {
		header, err := reader.Next()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		_, name, ok := strings.Cut(header.Name, "/")
		if !ok || header.Typeflag != tar.TypeReg || header.Size > maxSourceFile {
			continue
		}
		base, target := path.Base(name), ""
		switch {
		case name == base && strings.HasPrefix(base, "general") && strings.HasSuffix(base, ".bat"):
			target = "strategies/" + base
		case path.Dir(name) == "lists" && (strings.HasSuffix(base, ".txt") || strings.HasSuffix(base, ".txt.backup")):
			target = "lists/" + base
		case path.Dir(name) == "bin" && strings.HasSuffix(base, ".bin"):
			target = "bin/" + base
		case name == "lua/blobs.lua":
			target = "blobs.lua"
		case name == ".service/version.txt":
			target = "version"
		default:
			continue
		}
		content, err := io.ReadAll(reader)
		if err != nil {
			return nil, err
		}
		if total += len(content); total > maxSources {
			return nil, errors.New("the archive is too large")
		}
		out[target] = content
	}
}

func pack(content map[string][]byte) ([]byte, error) {
	names := make([]string, 0, len(content))
	for name := range content {
		names = append(names, name)
	}
	sort.Strings(names)
	var out bytes.Buffer
	writer := zip.NewWriter(&out)
	for _, name := range names {
		entry, err := writer.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate})
		if err != nil {
			return nil, err
		}
		if _, err = entry.Write(content[name]); err != nil {
			return nil, err
		}
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// fetchSources builds a new archive; what one of the smaller sources does not give is taken from the current one.
func fetchSources(ctx context.Context, client *http.Client, current files) ([]byte, error) {
	archive, err := download(ctx, client, flowsealURL, 32<<20)
	if err != nil {
		return nil, fmt.Errorf("Flowseal: %w", err)
	}
	content, err := collect(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("Flowseal: %w", err)
	}
	for name, url := range map[string]string{"byedpi.list": byeListURL, "telegram.txt": domainsURL} {
		data, err := download(ctx, client, url, 1<<20)
		if err != nil {
			data, err = current.read(name)
		}
		if err == nil {
			content[name] = data
		}
	}
	packed, err := pack(content)
	if err != nil {
		return nil, err
	}
	reader, err := zip.NewReader(bytes.NewReader(packed), int64(len(packed)))
	if err != nil {
		return nil, err
	}
	good := 0
	for _, preset := range (files{archive: reader}).presets() {
		if preset.Error == "" && preset.Engine == EngineZapret {
			good++
		}
	}
	if good == 0 {
		return nil, errors.New("Flowseal: this version of the app reads none of the new strategies")
	}
	return packed, nil
}

// replaceFile never leaves a half written file under the name.
func replaceFile(name string, content []byte) error {
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(name), ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(temporary.Name())
	_, err = temporary.Write(content)
	if err = errors.Join(err, temporary.Close()); err != nil {
		return err
	}
	_ = os.Chmod(temporary.Name(), 0o644)
	return os.Rename(temporary.Name(), name)
}

// Preset is a ready strategy of one of the sources.
type Preset struct {
	ID       string `json:"id"`
	Engine   string `json:"engine"`
	Name     string `json:"name"`
	Strategy string `json:"strategy"`
	Error    string `json:"error,omitempty"`
}

func (f files) presets() []Preset {
	var out []Preset
	names := f.names("strategies")
	sort.SliceStable(names, func(i, j int) bool { return natural(names[i]) < natural(names[j]) })
	for _, file := range names {
		content, err := f.read("strategies/" + file)
		if err != nil {
			continue
		}
		name := strings.TrimSuffix(file, ".bat")
		preset := Preset{ID: "flowseal:" + name, Engine: EngineZapret, Name: "Flowseal: " + name}
		args, err := splitArgs(batCommand(string(content)))
		if err == nil {
			_, err = readZapret(args)
		}
		if err != nil {
			preset.Error = err.Error()
		}
		preset.Strategy = joinArgs(args)
		out = append(out, preset)
	}
	content, _ := f.read("byedpi.list")
	number := 0
	for _, line := range strings.Split(string(content), "\n") {
		if line = strings.TrimSpace(line); line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		number++
		preset := Preset{ID: fmt.Sprintf("byebyedpi:%d", number), Engine: EngineByeDPI, Name: fmt.Sprintf("ByeByeDPI: %d", number), Strategy: line}
		args, err := splitArgs(line)
		if err == nil {
			_, err = readByeOptions(args)
		}
		if err != nil {
			preset.Error = err.Error()
		}
		out = append(out, preset)
	}
	return out
}

// working leaves out what this system has no means for.
func (f files) working() []Preset {
	_, err := engineFiles()
	return slices.DeleteFunc(f.presets(), func(preset Preset) bool {
		if preset.Engine == EngineZapret {
			return err != nil
		}
		_, _, problem := (&OutboundOptions{Engine: EngineByeDPI, Strategy: preset.Strategy}).compile(f)
		return errors.Is(problem, errNoFakes) || errors.Is(problem, errOnlyLinux)
	})
}

var digits = regexp.MustCompile(`\d+`)

// natural makes ALT2 come before ALT10, and "general" alone before everything.
func natural(name string) string {
	name = strings.TrimSuffix(name, ".bat")
	return digits.ReplaceAllStringFunc(name, func(s string) string { return fmt.Sprintf("%06s", s) })
}

func (f files) preset(id string) (Preset, bool) {
	for _, preset := range f.presets() {
		if preset.ID == id && preset.Error == "" {
			return preset, true
		}
	}
	return Preset{}, false
}
