package dashboard

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
)

// The Network Access panel controls which host interface torii's port is
// published on. In Docker that's the compose port mapping, driven by TORII_BIND
// in the .env — which the running container can't change on its own (published
// ports are fixed at container creation). So this panel edits the mounted .env
// and tells the operator to re-run `docker compose up -d` to apply. If the .env
// isn't mounted (bare-metal, or not set up), it degrades to read-only guidance.

type networkResponse struct {
	Bind     string `json:"bind"`     // current TORII_BIND
	Mode     string `json:"mode"`     // localhost | lan | custom
	CanApply bool   `json:"canApply"` // whether we can write the .env
}

func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request) {
	envFile := os.Getenv("TORII_ENV_FILE")

	if r.Method == http.MethodPost {
		var body struct {
			Bind string `json:"bind"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&body); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		bind := strings.TrimSpace(body.Bind)
		if !validBind(bind) {
			http.Error(w, "invalid bind address; use 127.0.0.1, 0.0.0.0, or an IP", http.StatusBadRequest)
			return
		}
		if envFile == "" {
			http.Error(w, "this deployment doesn't manage the bind here; set listen_addr in config and restart", http.StatusBadRequest)
			return
		}
		if err := setEnvVar(envFile, "TORII_BIND", bind); err != nil {
			http.Error(w, "could not write the env file: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]string{
			"status": "saved",
			"note":   "run `docker compose up -d` on the host to apply the new binding",
		})
		return
	}

	bind := os.Getenv("TORII_BIND")
	if bind == "" {
		bind = "127.0.0.1"
	}
	writeJSON(w, networkResponse{Bind: bind, Mode: bindMode(bind), CanApply: envFile != ""})
}

func validBind(b string) bool {
	return b == "127.0.0.1" || b == "0.0.0.0" || net.ParseIP(b) != nil
}

func bindMode(b string) string {
	switch b {
	case "127.0.0.1", "localhost", "::1":
		return "localhost"
	case "0.0.0.0", "::":
		return "lan"
	default:
		return "custom"
	}
}

// setEnvVar updates (or appends) KEY=value in a dotenv-style file, atomically,
// preserving the rest of the file (comments, other vars).
func setEnvVar(path, key, value string) error {
	data, err := os.ReadFile(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	lines := strings.Split(string(data), "\n")
	found := false
	for i, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), key+"=") {
			lines[i] = key + "=" + value
			found = true
			break
		}
	}
	if !found {
		lines = append(lines, key+"="+value)
	}
	out := strings.Join(lines, "\n")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(out), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
