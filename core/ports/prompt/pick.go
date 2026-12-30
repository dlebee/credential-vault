package prompt

import (
	"context"
	"fmt"
)

// PickRow is one line of a PickRequest.
type PickRow struct {
	// Name is the line's name, and Detail an optional second line under it.
	Name, Detail string
	// Group is the row's index in Groups; not used without Groups.
	Group int
}

// PickRequest is a list to choose one row from, such as the items of a
// password manager. It is plain data: names in it that someone else wrote
// are made safe to show by the caller.
type PickRequest struct {
	// Title is the heading, and Sub an optional line under it.
	Title, Sub string
	// Groups fill a menu that narrows the list, after AllGroups ("All
	// vaults"). Without Groups there is no menu.
	Groups    []string
	AllGroups string
	Rows      []PickRow
	// Empty is what the window says when there are no rows.
	Empty string
}

// Validate reports whether the request can be shown.
func (r PickRequest) Validate() error {
	if err := checkField(r.Title, "title"); err != nil {
		return err
	}
	if err := checkField(r.Empty, "empty text"); err != nil {
		return err
	}
	if r.Sub != "" {
		if err := checkField(r.Sub, "sub"); err != nil {
			return err
		}
	}
	if len(r.Groups) > 0 {
		if err := checkField(r.AllGroups, "all groups"); err != nil {
			return err
		}
	}
	for _, g := range r.Groups {
		if err := checkField(g, "group"); err != nil {
			return err
		}
	}
	for _, row := range r.Rows {
		if err := checkField(row.Name, "row name"); err != nil {
			return err
		}
		if row.Detail != "" {
			if err := checkField(row.Detail, "row detail"); err != nil {
				return err
			}
		}
		if len(r.Groups) > 0 && (row.Group < 0 || row.Group >= len(r.Groups)) {
			return fmt.Errorf("prompt: a row is in group %d of %d", row.Group, len(r.Groups))
		}
	}
	return nil
}

// Picker is the optional part of a Prompter that shows a PickRequest in a
// native window with a search field. Pick returns the index of the chosen row
// in Rows, or ErrCancelled when the person dismisses the window.
type Picker interface {
	Pick(ctx context.Context, req PickRequest) (int, error)
}
