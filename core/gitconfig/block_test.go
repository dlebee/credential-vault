package gitconfig

import (
	"errors"
	"testing"
)

func TestRemoveBlock(t *testing.T) {
	t.Parallel()
	const (
		begin = "# >>> credential-vault: git"
		end   = "# <<< credential-vault"
		block = begin + "\n[include]\n\tpath = /x/config\n" + end + "\n"
	)
	tests := []struct {
		name string
		in   string
		want string
		open bool
	}{
		{name: "no block", in: "[user]\n\tname = a\n", want: "[user]\n\tname = a\n"},
		{name: "empty", in: "", want: ""},
		{name: "block at the end", in: "[user]\n\tname = a\n" + block, want: "[user]\n\tname = a\n"},
		{name: "block in the middle", in: "[user]\n" + block + "[alias]\n\tco = checkout\n", want: "[user]\n[alias]\n\tco = checkout\n"},
		{name: "two blocks", in: block + "[core]\n" + block, want: "[core]\n"},
		{name: "crlf lines", in: "[user]\r\n" + begin + "\r\nx\r\n" + end + "\r\n[core]\r\n", want: "[user]\r\n[core]\r\n"},
		{name: "end without a line break", in: "[user]\n" + begin + "\nx\n" + end, want: "[user]\n"},
		{name: "end line alone is kept", in: "[user]\n" + end + "\n", want: "[user]\n" + end + "\n"},
		{name: "marker inside a longer line is kept", in: "x " + begin + "\n[core]\n", want: "x " + begin + "\n[core]\n"},
		{name: "indented begin line", in: "[user]\n\t" + begin + "\nx\n" + end + "\n[core]\n", want: "[user]\n[core]\n"},
		{name: "spaces after the begin line", in: begin + "  \nx\n" + end + "\n[core]\n", want: "[core]\n"},
		{name: "indented begin line without end", in: "  " + begin + " \n[core]\n", open: true},
		{name: "end line missing", in: "[user]\n" + begin + "\n[include]\n\tpath = /x/config\n[alias]\n\tco = checkout\n", open: true},
		{name: "end line missing after a whole block", in: block + "[core]\n" + begin + "\n[alias]\n", open: true},
		{name: "spaces after the end line", in: begin + "\nx\n" + end + " \n[alias]\n", want: "[alias]\n"},
		{name: "end line edited", in: begin + "\nx\n" + end + " x\n[alias]\n", open: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := RemoveBlock(tt.in, begin, end)
			if tt.open {
				if !errors.Is(err, ErrOpenBlock) || got != "" {
					t.Fatalf("got %q, %v; want ErrOpenBlock and no text", got, err)
				}
				return
			}
			if err != nil || got != tt.want {
				t.Fatalf("got %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// Whatever HasBlock calls a block, RemoveBlock removes or refuses: the two
// never disagree about a begin line.
func TestHasBlockAgreesWithRemoveBlock(t *testing.T) {
	t.Parallel()
	const (
		begin = "# >>> credential-vault: git"
		end   = "# <<< credential-vault"
	)
	for _, text := range []string{
		begin + "\nx\n" + end + "\n",
		"\t" + begin + "\nx\n" + end + "\n",
		begin + " \t\r\nx\r\n  " + end + "\r\n",
		"  " + begin + "\n[core]\n",
		"x" + begin + "\n",
		"# see " + begin + " below\n",
		"[core]\n",
		"",
	} {
		has := HasBlock(text, begin)
		out, err := RemoveBlock(text, begin, end)
		changed := err != nil || out != text
		if has != changed {
			t.Errorf("%q: HasBlock = %v, but RemoveBlock gave %q, %v", text, has, out, err)
		}
	}
}
