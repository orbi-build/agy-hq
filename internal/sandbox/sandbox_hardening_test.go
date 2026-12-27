package sandbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func makeSandboxTestDir(t *testing.T, root string, rels ...string) {
	t.Helper()
	for _, rel := range rels {
		if err := os.MkdirAll(filepath.Join(root, rel), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
	}
}

func hasArgTriple(args []string, a, b, c string) bool {
	for i := 0; i+2 < len(args); i++ {
		if args[i] == a && args[i+1] == b && args[i+2] == c {
			return true
		}
	}
	return false
}

func hasArgPair(args []string, a, b string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == a && args[i+1] == b {
			return true
		}
	}
	return false
}

func TestBuildBwrapArgsBindsVaultMemoryReadOnly(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	vaultDir := t.TempDir()
	makeSandboxTestDir(t, vaultDir, "notes", "memory", "inbox")

	args := BuildBwrapArgs(vaultDir, vaultDir, false, []string{"sh", "-c", "true"})
	memoryDir := filepath.Join(vaultDir, "memory")
	notesDir := filepath.Join(vaultDir, "notes")
	inboxDir := filepath.Join(vaultDir, "inbox")

	if !hasArgTriple(args, "--ro-bind", memoryDir, memoryDir) {
		t.Fatalf("expected read-only bind of memory dir %s in bwrap args:\n%v", memoryDir, args)
	}
	if hasArgTriple(args, "--bind", memoryDir, memoryDir) || hasArgPair(args, "--bind", memoryDir) {
		t.Fatalf("memory dir %s must not be mounted read-write in bwrap args:\n%v", memoryDir, args)
	}
	if !hasArgTriple(args, "--bind", notesDir, notesDir) {
		t.Fatalf("expected writable bind of notes dir %s in bwrap args:\n%v", notesDir, args)
	}
	if !hasArgTriple(args, "--bind", inboxDir, inboxDir) {
		t.Fatalf("expected writable bind of inbox dir %s in bwrap args:\n%v", inboxDir, args)
	}
}

func TestBuildBwrapArgsMasksCLICredentialDirs(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	vaultDir := t.TempDir()
	makeSandboxTestDir(t, vaultDir, "private", "notes", "memory", "inbox")
	makeSandboxTestDir(t, home,
		".xurl",
		filepath.Join(".gemini", "config", "plugins"),
		".ssh",
		".gnupg",
		".aws",
		filepath.Join(".config", "gcloud"),
		filepath.Join(".config", "gh"),
	)

	args := BuildBwrapArgs(vaultDir, vaultDir, false, []string{"sh", "-c", "true"})
	for _, rel := range []string{
		".xurl",
		filepath.Join(".gemini", "config", "plugins"),
		".ssh",
		".gnupg",
		".aws",
		filepath.Join(".config", "gcloud"),
		filepath.Join(".config", "gh"),
	} {
		maskDir := filepath.Join(home, rel)
		if !hasArgPair(args, "--tmpfs", maskDir) {
			t.Fatalf("expected --tmpfs mask for %s in bwrap args:\n%v", maskDir, args)
		}
	}
}

func TestBuildSeatbeltProfileMasksCredentialsAndReadOnlyMemory(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	vaultDir := t.TempDir()
	makeSandboxTestDir(t, vaultDir, "private", "memory")
	makeSandboxTestDir(t, home,
		".xurl",
		filepath.Join(".gemini", "config", "plugins"),
		".ssh",
		".gnupg",
		".aws",
		filepath.Join(".config", "gcloud"),
		filepath.Join(".config", "gh"),
	)

	profile := BuildSeatbeltProfile(vaultDir, false)

	for _, rel := range []string{
		".xurl",
		filepath.Join(".gemini", "config", "plugins"),
		".ssh",
		".gnupg",
		".aws",
		filepath.Join(".config", "gcloud"),
		filepath.Join(".config", "gh"),
	} {
		maskDir := filepath.Join(home, rel)
		want := "(deny file-read* file-write* (subpath " + strconvQuote(maskDir) + "))"
		if !strings.Contains(profile, want) {
			t.Fatalf("expected Seatbelt deny rule %q, got profile:\n%s", want, profile)
		}
	}

	memoryDir := filepath.Join(vaultDir, "memory")
	wantRead := "(allow file-read* (subpath " + strconvQuote(memoryDir) + "))"
	wantWriteDeny := "(deny file-write* (subpath " + strconvQuote(memoryDir) + "))"
	if !strings.Contains(profile, wantRead) {
		t.Fatalf("expected Seatbelt file-read* allow for memory %s, got profile:\n%s", memoryDir, profile)
	}
	if !strings.Contains(profile, wantWriteDeny) {
		t.Fatalf("expected Seatbelt file-write* deny for memory %s, got profile:\n%s", memoryDir, profile)
	}
	for _, line := range strings.Split(profile, "\n") {
		if strings.Contains(line, "(deny file-read*") && strings.Contains(line, memoryDir) {
			t.Fatalf("memory dir %s must remain readable in Seatbelt profile, found deny line %q", memoryDir, line)
		}
	}
}

func strconvQuote(s string) string {
	escaped := strings.ReplaceAll(s, `\`, `\\`)
	escaped = strings.ReplaceAll(escaped, `"`, `\"`)
	return `"` + escaped + `"`
}
