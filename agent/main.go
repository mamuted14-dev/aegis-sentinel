package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type AgentConfig struct {
	ServerURL            string `json:"server_url"`
	AgentID              string `json:"agent_id"`
	AgentKey             string `json:"agent_key"`
	TenantID             string `json:"tenant_id"`
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
}

type EnrollRequest struct {
	EnrollmentToken string `json:"enrollment_token"`
	Hostname        string `json:"hostname"`
	OS              string `json:"os"`
	IPAddress       string `json:"ip_address"`
}

type EnrollResponse struct {
	AgentID              string `json:"agent_id"`
	AgentKey             string `json:"agent_key"`
	TenantID             string `json:"tenant_id"`
	HeartbeatIntervalSec int    `json:"heartbeat_interval_sec"`
}

type HeartbeatRequest struct {
	OS        string `json:"os"`
	IPAddress string `json:"ip_address"`
	OSPretty  string `json:"os_pretty,omitempty"`
	OSRelease string `json:"os_release,omitempty"`
	CPUModel  string `json:"cpu_model,omitempty"`
	RAMMB     int    `json:"ram_mb,omitempty"`
	GPUModel  string `json:"gpu_model,omitempty"`
	MachineID string `json:"machine_id,omitempty"`
}

type PendingJob struct {
	JobID       string `json:"job_id"`
	Action      string `json:"action"`
	PackageName string `json:"package_name"`
	Nonce       string `json:"nonce"`
	ExpiresAt   string `json:"expires_at"`
	Signature   string `json:"signature"`
}

type ContainmentCommand struct {
	Isolated  bool   `json:"isolated"`
	Nonce     string `json:"nonce"`
	ExpiresAt string `json:"expires_at"`
	Signature string `json:"signature"`
}

type HeartbeatResponse struct {
	Status      string              `json:"status"`
	Isolated    bool                `json:"isolated"`
	ServerTime  string              `json:"server_time"`
	PendingJob  *PendingJob         `json:"pending_job,omitempty"`
	Containment *ContainmentCommand `json:"containment,omitempty"`
}

type JobResultRequest struct {
	ExitCode         int    `json:"exit_code"`
	InstalledVersion string `json:"installed_version"`
	RebootRequired   bool   `json:"reboot_required"`
	OutputSummary    string `json:"output_summary"`
}

type PackageItem struct {
	Ecosystem    string `json:"ecosystem"`
	PackageName  string `json:"package_name"`
	Version      string `json:"version"`
	Architecture string `json:"architecture"`
}

type InventoryRequest struct {
	InventoryHash string        `json:"inventory_hash"`
	Packages      []PackageItem `json:"packages"`
}

func getPrimaryIP() string {
	conn, err := net.Dial("udp", "192.0.2.1:80")
	if err != nil {
		return "127.0.0.1"
	}
	defer conn.Close()
	localAddr := conn.LocalAddr().(*net.UDPAddr)
	return localAddr.IP.String()
}

func getOSDescription() string {
	return fmt.Sprintf("%s (%s)", runtime.GOOS, runtime.GOARCH)
}

func collectHardwareTelemetry() (osPretty, osRelease, cpuModel string, ramMB int, gpuModel, machineID string) {
	osPretty, osRelease, cpuModel, gpuModel, machineID = getOSDescription(), "", "N/D", "N/D", "N/D"
	if runtime.GOOS != "linux" {
		return
	}

	if data, err := os.ReadFile("/etc/os-release"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "PRETTY_NAME=") {
				osPretty = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"")
			} else if strings.HasPrefix(line, "VERSION_ID=") {
				osRelease = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), "\"")
			}
		}
	}

	if data, err := os.ReadFile("/proc/cpuinfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "model name") {
				if parts := strings.SplitN(line, ":", 2); len(parts) == 2 {
					cpuModel = strings.TrimSpace(parts[1])
					break
				}
			}
		}
	}

	if data, err := os.ReadFile("/proc/meminfo"); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "MemTotal:") {
				fields := strings.Fields(line)
				if len(fields) >= 2 {
					if kb, convErr := strconv.Atoi(fields[1]); convErr == nil {
						ramMB = kb / 1024
					}
				}
				break
			}
		}
	}

	if data, err := os.ReadFile("/etc/machine-id"); err == nil {
		if mid := strings.TrimSpace(string(data)); mid != "" {
			machineID = mid
		}
	}

	if matches, err := filepath.Glob("/sys/class/drm/card*/device/uevent"); err == nil && len(matches) > 0 {
		if data, err := os.ReadFile(matches[0]); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				if strings.HasPrefix(line, "DRIVER=") {
					gpuModel = strings.TrimPrefix(line, "DRIVER=")
					break
				}
			}
		}
	}
	return
}

func defaultConfigPath() string {
	if runtime.GOOS == "windows" {
		return filepath.Join(os.Getenv("ProgramData"), "AegisGuard", "agent.json")
	}
	return "/etc/aegis-guard/agent.json"
}

func saveConfig(path string, cfg AgentConfig) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0600)
}

func loadConfig(path string) (AgentConfig, error) {
	var cfg AgentConfig
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	return cfg, err
}

func enroll(serverURL, token, configPath string) error {
	hostname, err := os.Hostname()
	if err != nil {
		hostname = "unknown-host"
	}

	reqBody := EnrollRequest{
		EnrollmentToken: token,
		Hostname:        hostname,
		OS:              getOSDescription(),
		IPAddress:       getPrimaryIP(),
	}
	payload, _ := json.Marshal(reqBody)

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(serverURL+"/api/agents/enroll", "application/json", bytes.NewBuffer(payload))
	if err != nil {
		return fmt.Errorf("falha de ligação ao servidor: %w", err)
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("erro no registo (HTTP %d): %s", resp.StatusCode, string(bodyBytes))
	}

	var enrollResp EnrollResponse
	if err := json.Unmarshal(bodyBytes, &enrollResp); err != nil {
		return fmt.Errorf("resposta inválida do servidor: %w", err)
	}

	cfg := AgentConfig{
		ServerURL:            serverURL,
		AgentID:              enrollResp.AgentID,
		AgentKey:             enrollResp.AgentKey,
		TenantID:             enrollResp.TenantID,
		HeartbeatIntervalSec: enrollResp.HeartbeatIntervalSec,
	}

	if err := saveConfig(configPath, cfg); err != nil {
		return fmt.Errorf("falha ao gravar configuração segura: %w", err)
	}

	log.Printf("[ENROLL OK] Agente registado com ID=%s no Tenant=%s (config em %s)", cfg.AgentID, cfg.TenantID, configPath)
	return nil
}

func getLinuxEcosystem() string {
	data, err := os.ReadFile("/etc/os-release")
	if err == nil && strings.Contains(strings.ToLower(string(data)), "ubuntu") {
		return "Ubuntu"
	}
	return "Debian"
}

func collectPackages() ([]PackageItem, error) {
	if runtime.GOOS != "linux" {
		return []PackageItem{}, nil
	}

	// Execute dpkg-query directly without invoking a shell (security-gate-auditor)
	cmd := exec.Command("dpkg-query", "-W", "-f=${Package}\t${Version}\t${Architecture}\n")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("dpkg-query failed: %w", err)
	}

	eco := getLinuxEcosystem()
	var pkgs []PackageItem
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" {
			continue
		}
		parts := strings.Split(line, "\t")
		if len(parts) < 2 {
			continue
		}
		arch := "amd64"
		if len(parts) >= 3 && parts[2] != "" {
			arch = parts[2]
		}
		pkgs = append(pkgs, PackageItem{
			Ecosystem:    eco,
			PackageName:  parts[0],
			Version:      parts[1],
			Architecture: arch,
		})
	}
	return pkgs, nil
}

func computeInventoryHash(pkgs []PackageItem) string {
	lines := make([]string, 0, len(pkgs))
	for _, p := range pkgs {
		lines = append(lines, fmt.Sprintf("%s|%s|%s|%s", p.Ecosystem, p.PackageName, p.Version, p.Architecture))
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

func sendInventory(client *http.Client, cfg AgentConfig, pkgs []PackageItem, invHash string) error {
	payload, err := json.Marshal(InventoryRequest{
		InventoryHash: invHash,
		Packages:      pkgs,
	})
	if err != nil {
		return err
	}

	req, err := http.NewRequest("POST", cfg.ServerURL+"/api/agents/inventory", bytes.NewBuffer(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Id", cfg.AgentID)
	req.Header.Set("X-Agent-Key", cfg.AgentKey)

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	bodyBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(bodyBytes))
	}
	log.Printf("[INVENTORY] HTTP %d | Pacotes=%d | %s", resp.StatusCode, len(pkgs), strings.TrimSpace(string(bodyBytes)))
	return nil
}

var (
	debianPkgRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}$`)
	nonceMu     sync.Mutex
)

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func defaultNoncePath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "nonces.json")
}

func loadNonces(path string) map[string]bool {
	out := make(map[string]bool)
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	_ = json.Unmarshal(data, &out)
	return out
}

func saveNonces(path string, nonces map[string]bool) {
	if len(nonces) > 500 {
		trimmed := make(map[string]bool)
		count := 0
		for k := range nonces {
			trimmed[k] = true
			count++
			if count >= 250 {
				break
			}
		}
		nonces = trimmed
	}
	data, err := json.Marshal(nonces)
	if err == nil {
		_ = os.WriteFile(path, data, 0600)
	}
}

func verifyHMAC(agentKey, canonical, signatureHex string) bool {
	keyHash := sha256Hex(agentKey)
	mac := hmac.New(sha256.New, []byte(keyHash))
	mac.Write([]byte(canonical))
	expected := mac.Sum(nil)
	sigBytes, err := hex.DecodeString(strings.ToLower(signatureHex))
	return err == nil && hmac.Equal(sigBytes, expected)
}

func verifyContainment(cfg AgentConfig, c ContainmentCommand, noncePath string) error {
	expTime, err := time.Parse(time.RFC3339Nano, c.ExpiresAt)
	if err != nil || time.Now().UTC().After(expTime) {
		return fmt.Errorf("comando de contenção expirado")
	}
	canonical := fmt.Sprintf("%s|%t|%s|%s", cfg.AgentID, c.Isolated, c.Nonce, c.ExpiresAt)
	if !verifyHMAC(cfg.AgentKey, canonical, c.Signature) {
		return fmt.Errorf("assinatura HMAC-SHA256 de contenção inválida")
	}
	nonceMu.Lock()
	defer nonceMu.Unlock()
	nonces := loadNonces(noncePath)
	if nonces[c.Nonce] {
		return fmt.Errorf("replay detetado em contenção (%s)", c.Nonce)
	}
	nonces[c.Nonce] = true
	saveNonces(noncePath, nonces)
	return nil
}

func applyFailSafeIsolation(serverURL string, isolated bool) {
	if runtime.GOOS != "linux" {
		return
	}
	tableExists := exec.Command("nft", "list", "table", "inet", "aegis_isolation").Run() == nil

	if !isolated {
		if tableExists {
			if out, err := exec.Command("nft", "delete", "table", "inet", "aegis_isolation").CombinedOutput(); err != nil {
				log.Printf("[WARN] Falha ao remover isolamento nftables: %v (%s)", err, strings.TrimSpace(string(out)))
			} else {
				log.Printf("[CONTAINMENT] Isolamento removido — máquina libertada")
			}
		}
		return
	}

	if tableExists {
		return
	}

	parsed, err := url.Parse(serverURL)
	if err != nil {
		log.Printf("[WARN] ServerURL inválido para fail-safe: %v", err)
		return
	}
	host := parsed.Hostname()
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}

	nftScript := fmt.Sprintf(`table inet aegis_isolation {
  chain input {
    type filter hook input priority 0; policy drop;
    iif "lo" accept
    ct state established,related accept
    ip saddr %s tcp sport %s accept
  }
  chain output {
    type filter hook output priority 0; policy drop;
    oif "lo" accept
    ct state established,related accept
    ip daddr %s tcp dport %s accept
  }
}
`, host, port, host, port)

	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(nftScript)
	if out, err := cmd.CombinedOutput(); err != nil {
		log.Printf("[WARN] Falha ao aplicar isolamento nftables: %v (%s)", err, strings.TrimSpace(string(out)))
	} else {
		log.Printf("[CONTAINMENT] Isolamento fail-safe ATIVO (Control Tower %s:%s permitido)", host, port)
	}
}

func verifyAndClaimJob(cfg AgentConfig, job PendingJob, noncePath string) error {
	expTime, err := time.Parse(time.RFC3339Nano, job.ExpiresAt)
	if err != nil || time.Now().UTC().After(expTime) {
		return fmt.Errorf("job %s expirado ou timestamp inválido", job.JobID)
	}

	keyHash := sha256Hex(cfg.AgentKey)
	canonical := fmt.Sprintf("%s|%s|%s|%s|%s|%s", cfg.AgentID, job.JobID, job.Action, job.PackageName, job.Nonce, job.ExpiresAt)
	mac := hmac.New(sha256.New, []byte(keyHash))
	mac.Write([]byte(canonical))
	expected := hex.EncodeToString(mac.Sum(nil))

	sigBytes, err := hex.DecodeString(strings.ToLower(job.Signature))
	expBytes, _ := hex.DecodeString(expected)
	if err != nil || !hmac.Equal(sigBytes, expBytes) {
		return fmt.Errorf("assinatura HMAC-SHA256 inválida para job %s", job.JobID)
	}

	if job.Action != "apt_upgrade_pkg" || !debianPkgRe.MatchString(job.PackageName) {
		return fmt.Errorf("ação ou pacote não permitido: %s (%s)", job.Action, job.PackageName)
	}

	nonceMu.Lock()
	defer nonceMu.Unlock()
	nonces := loadNonces(noncePath)
	if nonces[job.Nonce] {
		return fmt.Errorf("replay detetado para nonce %s", job.Nonce)
	}
	nonces[job.Nonce] = true
	saveNonces(noncePath, nonces)
	return nil
}

func reportJobResult(client *http.Client, cfg AgentConfig, jobID string, res JobResultRequest) {
	payload, err := json.Marshal(res)
	if err != nil {
		return
	}
	req, err := http.NewRequest("POST", fmt.Sprintf("%s/api/agents/jobs/%s/result", cfg.ServerURL, jobID), bytes.NewBuffer(payload))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Id", cfg.AgentID)
	req.Header.Set("X-Agent-Key", cfg.AgentKey)
	resp, err := client.Do(req)
	if err != nil {
		log.Printf("[WARN] Falha ao reportar resultado do job %s: %v", jobID, err)
		return
	}
	resp.Body.Close()
	log.Printf("[JOB RESULT] %s | HTTP %d | Exit=%d | Versão=%s | Reboot=%v", jobID, resp.StatusCode, res.ExitCode, res.InstalledVersion, res.RebootRequired)
}

func executePatchJob(cfg AgentConfig, job PendingJob) {
	client := &http.Client{Timeout: 20 * time.Second}
	if runtime.GOOS != "linux" {
		reportJobResult(client, cfg, job.JobID, JobResultRequest{
			ExitCode:      1,
			OutputSummary: "Execução remota suportada apenas em Linux Debian/Ubuntu nesta etapa",
		})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	env := append(os.Environ(), "DEBIAN_FRONTEND=noninteractive")

	updCmd := exec.CommandContext(ctx, "apt-get", "update", "-qq")
	updCmd.Env = env
	if out, err := updCmd.CombinedOutput(); err != nil {
		reportJobResult(client, cfg, job.JobID, JobResultRequest{
			ExitCode:      1,
			OutputSummary: fmt.Sprintf("apt-get update falhou: %v | %s", err, strings.TrimSpace(string(out))),
		})
		return
	}

	instCmd := exec.CommandContext(ctx, "apt-get", "install", "-y", "--only-upgrade", job.PackageName)
	instCmd.Env = env
	instOut, instErr := instCmd.CombinedOutput()
	exitCode := 0
	if instErr != nil {
		exitCode = 1
	}

	verCmd := exec.Command("dpkg-query", "-W", "-f=${Version}", job.PackageName)
	verOut, _ := verCmd.Output()
	installedVersion := strings.TrimSpace(string(verOut))

	_, rebootErr := os.Stat("/var/run/reboot-required")
	rebootRequired := rebootErr == nil

	summary := strings.TrimSpace(string(instOut))
	if len(summary) > 900 {
		summary = summary[len(summary)-900:]
	}

	reportJobResult(client, cfg, job.JobID, JobResultRequest{
		ExitCode:         exitCode,
		InstalledVersion: installedVersion,
		RebootRequired:   rebootRequired,
		OutputSummary:    summary,
	})

	if exitCode == 0 {
		if pkgs, err := collectPackages(); err == nil && len(pkgs) > 0 {
			_ = sendInventory(client, cfg, pkgs, computeInventoryHash(pkgs))
		}
	}
}

func runHeartbeatLoop(configPath string) {
	cfg, err := loadConfig(configPath)
	if err != nil {
		log.Fatalf("[ERRO] Configuração não encontrada em %s. Execute primeiro com -enroll <TOKEN>", configPath)
	}

	interval := time.Duration(cfg.HeartbeatIntervalSec) * time.Second
	if interval < 5*time.Second {
		interval = 15 * time.Second
	}

	client := &http.Client{Timeout: 20 * time.Second}
	noncePath := defaultNoncePath(configPath)
	log.Printf("[START] Aegis Agent ativo (ID=%s | Intervalo=%v)", cfg.AgentID, interval)

	var lastInventoryHash string
	var lastInventorySent time.Time
	const inventoryInterval = 6 * time.Hour

	for {
		osPretty, osRel, cpuModel, ramMB, gpuModel, machineID := collectHardwareTelemetry()
		hbReq := HeartbeatRequest{
			OS:        getOSDescription(),
			IPAddress: getPrimaryIP(),
			OSPretty:  osPretty,
			OSRelease: osRel,
			CPUModel:  cpuModel,
			RAMMB:     ramMB,
			GPUModel:  gpuModel,
			MachineID: machineID,
		}
		payload, _ := json.Marshal(hbReq)

		req, err := http.NewRequest("POST", cfg.ServerURL+"/api/agents/heartbeat", bytes.NewBuffer(payload))
		if err == nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Agent-Id", cfg.AgentID)
			req.Header.Set("X-Agent-Key", cfg.AgentKey)

			resp, err := client.Do(req)
			if err != nil {
				log.Printf("[WARN] Falha ao enviar heartbeat: %v", err)
			} else {
				var hbResp HeartbeatResponse
				_ = json.NewDecoder(resp.Body).Decode(&hbResp)
				resp.Body.Close()
				log.Printf("[HEARTBEAT] HTTP %d | Estado=%s | Isolado=%v", resp.StatusCode, hbResp.Status, hbResp.Isolated)

				if hbResp.Containment != nil {
					if err := verifyContainment(cfg, *hbResp.Containment, noncePath); err != nil {
						log.Printf("[SECURITY BLOCK] %v", err)
					} else {
						applyFailSafeIsolation(cfg.ServerURL, hbResp.Containment.Isolated)
					}
				}

				if hbResp.PendingJob != nil {
					job := *hbResp.PendingJob
					if err := verifyAndClaimJob(cfg, job, noncePath); err != nil {
						log.Printf("[SECURITY BLOCK] %v", err)
						reportJobResult(client, cfg, job.JobID, JobResultRequest{
							ExitCode:      1,
							OutputSummary: err.Error(),
						})
					} else {
						log.Printf("[JOB EXEC] A iniciar patch assinado %s (%s)", job.JobID, job.PackageName)
						go executePatchJob(cfg, job)
					}
				}
			}
		}

		if lastInventorySent.IsZero() || time.Since(lastInventorySent) >= inventoryInterval {
			pkgs, err := collectPackages()
			if err != nil {
				log.Printf("[WARN] Falha ao recolher pacotes: %v", err)
			} else if len(pkgs) > 0 {
				invHash := computeInventoryHash(pkgs)
				if invHash != lastInventoryHash || time.Since(lastInventorySent) >= inventoryInterval {
					if err := sendInventory(client, cfg, pkgs, invHash); err != nil {
						log.Printf("[WARN] Falha ao enviar inventário: %v", err)
					} else {
						lastInventoryHash = invHash
						lastInventorySent = time.Now()
					}
				}
			}
		}

		time.Sleep(interval)
	}
}

func main() {
	serverURL := flag.String("server", "https://sentinel.example.com", "URL base do Control Tower Aegis Guard")
	enrollToken := flag.String("enroll", "", "Token único de registo (One-Time Enrollment Token)")
	configPath := flag.String("config", defaultConfigPath(), "Caminho do ficheiro de configuração do agente")
	flag.Parse()

	if *enrollToken != "" {
		if err := enroll(*serverURL, *enrollToken, *configPath); err != nil {
			log.Fatalf("[FALHA ENROLL] %v", err)
		}
		return
	}

	runHeartbeatLoop(*configPath)
}
