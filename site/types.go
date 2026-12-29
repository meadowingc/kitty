package site

import (
	"errors"
	"fmt"
	"kitty/database"
	"math"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var fieldName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

func commaList(input string) []string {
	var list []string
	for part := range strings.SplitSeq(input, ",") {
		if v := strings.TrimSpace(part); v != "" {
			list = append(list, v)
		}
	}
	return list
}

func updateType(r *http.Request, src *database.Source) error {
	name := strings.TrimSpace(r.FormValue("name"))
	spec := database.EntryType{
		Archive: r.FormValue("archive") == "on", Feed: r.FormValue("feed") == "on", Search: r.FormValue("search") == "on",
		Prefix: strings.Trim(r.FormValue("prefix"), "/ "), Layout: r.FormValue("template"), Fields: map[string]string{},
	}
	for _, pair := range commaList(r.FormValue("fields")) {
		key, kind, _ := strings.Cut(pair, ":")
		if spec.Fields[key] != "" {
			return errors.New("duplicate field")
		}
		spec.Fields[key] = strings.TrimSpace(kind)
	}
	if err := validateType(name, spec); err != nil {
		return err
	}
	if old, exists := src.Types[name]; exists {
		for key, kind := range old.Fields {
			if spec.Fields[key] != kind {
				return fmt.Errorf("keep the existing %s:%s field to preserve saved entries", key, kind)
			}
		}
	}
	src.Types[name] = spec
	return nil
}

func validateType(name string, spec database.EntryType) error {
	if !fieldName.MatchString(name) || spec.Prefix != "" && !database.ValidPath(spec.Prefix) {
		return errors.New("use a lowercase type name and a valid optional path prefix")
	}
	for key, kind := range spec.Fields {
		if !fieldName.MatchString(key) || kind != "text" && kind != "date" && kind != "number" && kind != "url" {
			return errors.New("use lowercase fields like author:text, rating:number, finished:date, source:url")
		}
	}
	if spec.Layout != "" && strings.Count(spec.Layout, "{{content}}") != 1 {
		return errors.New("include {{content}} once in the layout")
	}
	return nil
}

func readFields(r *http.Request, d *database.Revision, spec database.EntryType) error {
	d.Fields = map[string]string{}
	for key, kind := range spec.Fields {
		v := r.FormValue("field_" + d.Type + "_" + key)
		if v == "" {
			continue
		}
		switch kind {
		case "date":
			if _, err := time.Parse("2006-01-02", v); err != nil {
				return fmt.Errorf("choose a date for %s", key)
			}
		case "number":
			n, err := strconv.ParseFloat(v, 64)
			if err != nil || math.IsInf(n, 0) || math.IsNaN(n) {
				return fmt.Errorf("enter a number for %s", key)
			}
		case "url":
			u, err := url.Parse(v)
			if err != nil || u.Host == "" || u.Scheme != "https" && u.Scheme != "http" {
				return fmt.Errorf("enter an HTTP or HTTPS address for %s", key)
			}
		}
		d.Fields[key] = v
	}
	return nil
}
