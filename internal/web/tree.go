package web

import (
	"sort"
	"strings"
)

// noFolder is the folder filter's value for hosts outside any folder.
const noFolder = "none"

// treeNode is a folder in the host page's tree.
type treeNode struct {
	ID, Name, URL string
	Hosts         int // in it and below it
	Selected      bool
	Open          bool // on the way to the selected folder
	Children      []*treeNode
}

// tree builds the folder tree and counts the hosts outside any folder. Folders whose parent is gone
// stand at the top, and so does one of each loop of folders (an older server let those through), so
// every folder can be reached.
func (c *contents) tree(selected string, link func(id string) string) (roots []*treeNode, loose int) {
	own := map[string]int{}
	for _, h := range c.hosts {
		if c.folders[h.FolderID] == nil {
			loose++
		} else {
			own[h.FolderID]++
		}
	}
	below := map[string][]*folder{}
	var tops, rest []*folder
	for _, f := range c.sortedFolders() {
		if c.folders[f.ParentID] == nil {
			tops = append(tops, f)
		} else {
			below[f.ParentID] = append(below[f.ParentID], f)
			rest = append(rest, f)
		}
	}
	seen := map[string]bool{}
	var build func(f *folder) *treeNode
	build = func(f *folder) *treeNode {
		seen[f.ID] = true
		n := &treeNode{ID: f.ID, Name: f.Name, URL: link(f.ID), Hosts: own[f.ID], Selected: f.ID == selected}
		n.Open = n.Selected
		for _, k := range below[f.ID] {
			if seen[k.ID] {
				continue
			}
			kid := build(k)
			n.Children = append(n.Children, kid)
			n.Hosts += kid.Hosts
			n.Open = n.Open || kid.Open
		}
		sort.SliceStable(n.Children, func(i, j int) bool { return strings.ToLower(n.Children[i].Name) < strings.ToLower(n.Children[j].Name) })
		return n
	}
	for _, f := range append(tops, rest...) {
		if !seen[f.ID] {
			roots = append(roots, build(f))
		}
	}
	return roots, loose
}

// folderFilter is the test for "in folder f or below it"; "" is everywhere, noFolder outside any. A
// folder that is gone is dropped from the filter (returned as "").
func (c *contents) folderFilter(f string) (string, func(host) bool) {
	switch {
	case f == noFolder:
		return f, func(h host) bool { return c.folders[h.FolderID] == nil }
	case c.folders[f] == nil:
		return "", func(host) bool { return true }
	}
	in := c.inFolder(f)
	return f, func(h host) bool { return in[h.FolderID] }
}
