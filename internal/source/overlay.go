package source

import (
	"context"

	"blastmap/internal/analyze"
	"blastmap/internal/ghapi"
)

// maxPullFiles is GitHub's own limit for the file list of a pull request.
const maxPullFiles = 3000

// Overlay returns the files of base after a pull request, and the names of the
// changed files that matter. When there are none, base itself comes back.
func (r *Remote) Overlay(ctx context.Context, base *Files, commit string, changes []ghapi.PullFile) (*Files, []string, error) {
	out := &Files{Repo: base.Repo, Commit: commit, Data: map[string][]byte{}, Gaps: append([]analyze.Gap{}, base.Gaps...)}
	for k, v := range base.Data {
		out.Data[k] = v
	}
	var changed []string
	if len(changes) >= maxPullFiles {
		out.gap("", "the pull request changes 3000 files or more, and GitHub does not list the rest")
	}
	read := 0
	for _, c := range changes {
		if _, ok := Wanted(c.Previous); ok && c.Status == "renamed" {
			delete(out.Data, c.Previous)
			changed = append(changed, c.Previous)
		}
		limit, ok := Wanted(c.Name)
		if !ok || c.Status == "unchanged" {
			continue
		}
		changed = append(changed, c.Name)
		delete(out.Data, c.Name)
		switch {
		case c.Status == "removed":
			continue
		case limit == 0:
			out.Data[c.Name] = nil
			continue
		}
		if read++; read > maxManifests {
			out.gap(c.Name, "the pull request changes too many files; this one was not read")
			continue
		}
		data, err := r.read(ctx, base.Repo, commit, ghapi.TreeEntry{Path: c.Name, SHA: c.SHA}, limit)
		switch {
		case err != nil && r.temporary(ctx, err):
			return nil, nil, err
		case err != nil:
			out.gap(c.Name, "could not be downloaded: "+err.Error())
		case int64(len(data)) > limit:
			out.gap(c.Name, "is too large and was not read")
		default:
			out.Data[c.Name] = data
		}
	}
	if len(changed) == 0 && len(out.Gaps) == len(base.Gaps) {
		return base, nil, nil
	}
	return out, changed, nil
}
