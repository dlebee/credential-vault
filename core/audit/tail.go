package audit

import (
	"errors"
	"fmt"
)

// Tail returns the newest entries, newest first, at most limit of them. It
// reads segments from the last one backwards and stops as soon as it has
// enough, so its cost follows limit and not the age of the log. It does not
// check the chain: Verify and Inspect do that.
func (l *Log) Tail(limit int) ([]Entry, error) {
	if l == nil {
		return nil, errors.New("audit: tail: nil log")
	}
	if limit <= 0 {
		return nil, fmt.Errorf("audit: tail: limit %d is not positive", limit)
	}
	l.mu.RLock()
	defer l.mu.RUnlock()

	names, err := segmentNames(l.dir)
	if err != nil {
		return nil, fmt.Errorf("audit: tail: %w", err)
	}
	out := []Entry{}
	for i := len(names) - 1; i >= 0 && len(out) < limit; i-- {
		seg, err := loadSegment(l.dir, names[i])
		if err != nil {
			return nil, fmt.Errorf("audit: tail: %w", err)
		}
		if seg.empty {
			return nil, &BrokenLink{File: seg.name, Line: 1, Reason: BreakTruncated, Detail: "empty segment"}
		}
		if seg.tooBig {
			return nil, &BrokenLink{File: seg.name, Line: 1, Reason: BreakEdited, Detail: "segment is larger than the read limit"}
		}
		for j := len(seg.lines) - 1; j >= 0 && len(out) < limit; j-- {
			if seg.cut && j == len(seg.lines)-1 {
				return nil, &BrokenLink{File: seg.name, Line: j + 1, Reason: BreakTruncated, Detail: "record is cut off"}
			}
			e, err := parseEntry(seg.lines[j])
			if err != nil {
				return nil, fmt.Errorf("audit: tail: %s:%d: %w", seg.name, j+1, err)
			}
			out = append(out, e)
		}
	}
	return out, nil
}
