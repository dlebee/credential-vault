package onepassword

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The runs of a session share its terminal and its leader, take their
// arguments as they are, and do not mix.
func TestSession(t *testing.T) {
	ctx := context.Background()
	s, err := startSession(ctx, opEnv())
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	run := func(body string, args ...string) (string, error) {
		b, err := s.run(ctx, script(t, body), args, valueMax)
		return string(b), err
	}
	const where = `ps -o tty=,pgid= -p $$; `
	first, err := run(where + `(trap '' HUP; sleep 0.6; echo LATE; sleep 1; echo LATE; sleep 30) & echo $! >/dev/null; exit 0`)
	if err != nil || strings.Contains(first, "LATE") && !strings.HasSuffix(first, "LATE\n") {
		t.Fatalf("%q, %v", first, err)
	}
	first = strings.TrimSuffix(first, "LATE\n")
	if half, err := run(`printf half; exit 1`); err == nil || half != "half" {
		t.Fatalf("a run that fails: %q, %v", half, err)
	}
	args := []string{`$(echo x)`, "a  b", `"; exit 0; '`, `back\slash\n`, "-n", "*", "~", " lead"}
	again, err := run(`sleep 1; for a; do printf "<%s>\n" "$a"; done; ls /dev/fd | tr '\n' ' '; if read x < /dev/tty; then echo asked; fi; `+where, args...)
	want := ""
	for _, a := range args {
		want += "<" + a + ">\n"
	}
	// 3 and 4 are of ls itself.
	if err != nil || again != want+"0 1 2 3 4 "+first {
		t.Fatalf("%q, %v; the first run was %q", again, err, first)
	}
	if b, err := run(`exec cat /dev/zero`); err != nil || len(b) != valueMax+1 {
		t.Fatalf("endless output: %d bytes, %v", len(b), err)
	}
	if b, err := run(`echo more`); err == nil {
		t.Fatalf("a fifth run gave %q", b)
	}
	if got := s.cmd.Process.Pid; !strings.Contains(first, fmt.Sprint(got)) {
		t.Errorf("the group is not the holder's, %d: %q", got, first)
	}
}

// The app can go just as a run ends, when the holder's own answer fails before
// the terminal hangs up. What the run left is gone then too.
func TestSessionEndsWhenItsAnswerFails(t *testing.T) {
	s, err := startSession(context.Background(), opEnv())
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	pid := filepath.Join(t.TempDir(), "pid")
	s.status.Close()
	left := script(t, `trap '' HUP; (sleep 30) >/dev/null & echo $! > `+pid+`.new; mv `+pid+`.new `+pid)
	if _, err := s.requests.WriteString(left + "\n\n"); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(pid); err == nil && exec.Command("/bin/kill", "-0", strings.TrimSpace(string(b))).Run() != nil {
			return
		}
	}
	t.Fatal("what the run left is still there")
}

func TestSessionRefusesArguments(t *testing.T) {
	ctx := context.Background()
	s, err := startSession(ctx, opEnv())
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	for _, bad := range []string{"", "a\nb", "a\x00b"} {
		if b, err := s.run(ctx, "/bin/echo", []string{bad}, valueMax); err == nil {
			t.Errorf("%q gave %q", bad, b)
		}
	}
	if b, err := s.run(ctx, "/bin/echo", []string{"ok"}, valueMax); err != nil || string(b) != "ok\n" {
		t.Errorf("%q, %v", b, err)
	}
}

// A session is over after close, or a run past its limit: nothing runs in it.
func TestSessionEnds(t *testing.T) {
	hang := func(file string) string {
		return `(trap '' HUP TERM; exec sleep 30) & echo $! > "` + file + `"; trap '' HUP TERM; echo $$ > "` + file + `.op"; `
	}
	find := func(path string) func(context.Context) (string, error) {
		return func(context.Context) (string, error) { return path, nil }
	}
	ctx := context.Background()
	file := filepath.Join(t.TempDir(), "child")
	ok := script(t, hang(file)+"echo ok")
	run, end := inSession(find(ok))(ctx)
	if b, err := run(ctx, nil, valueMax); err != nil || string(b) != "ok\n" {
		t.Fatalf("%q, %v", b, err)
	}
	end()
	gone(t, file)
	if b, err := run(ctx, nil, valueMax); err == nil {
		t.Errorf("a run after the end gave %q", b)
	}
	end() // a second time does no harm

	run, end = inSession(find(script(t, hang(file)+"while :; do sleep 1; done")))(ctx)
	defer end()
	short, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if _, err := run(short, nil, valueMax); err == nil {
		t.Error("a run past its limit gave no error")
	}
	gone(t, file)
	gone(t, file+".op")
	if b, err := run(ctx, nil, valueMax); err == nil {
		t.Errorf("a run in a killed session gave %q", b)
	}

	// Between two runs the end of the pick's own context is enough.
	pick, stop := context.WithCancel(ctx)
	run, end = inSession(find(ok))(pick)
	defer end()
	if _, err := run(ctx, nil, valueMax); err != nil {
		t.Fatal(err)
	}
	stop()
	gone(t, file)
}

// The app is killed, with op running or between two runs: the holder ends by
// itself and takes op along, also one that ignores the hang-up.
func TestSessionEndsWithTheApp(t *testing.T) {
	if op := os.Getenv("CV_TEST_SESSION_OP"); op != "" { // the app
		s, err := startSession(context.Background(), opEnv())
		if err != nil {
			t.Fatal(err)
		}
		fmt.Printf("holder %d\n", s.cmd.Process.Pid)
		_, _ = s.run(context.Background(), op, nil, valueMax)
		time.Sleep(time.Minute)
		return
	}
	for name, last := range map[string]string{"op running": `while :; do sleep 1; done`, "between runs": `exec >&-`} {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "child")
			op := script(t, `(trap '' HUP TERM; exec sleep 60) >/dev/null & echo $! > "`+file+`"; trap '' HUP TERM; echo $$ > "`+file+`.op"; ps -o pgid= -p $$ > "`+file+`.holder"; `+last)
			app := exec.Command(os.Args[0], "-test.run=^TestSessionEndsWithTheApp$")
			app.Env = append(os.Environ(), "CV_TEST_SESSION_OP="+op)
			var said bytes.Buffer
			app.Stdout = &said
			if err := app.Start(); err != nil {
				t.Fatal(err)
			}
			for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				if b, _ := os.ReadFile(file + ".holder"); len(b) > 0 {
					break
				}
				if time.Now().After(end) {
					_ = app.Process.Kill()
					t.Fatal("op did not start")
				}
			}
			time.Sleep(300 * time.Millisecond)
			_ = app.Process.Kill() // SIGKILL: it can clean up nothing
			_ = app.Wait()
			gone(t, file+".holder")
			gone(t, file+".op")
			gone(t, file)
		})
	}
}
