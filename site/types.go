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

	"github.com/yuin/goldmark/util"
)

var fieldName = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)

func fieldLabel(key string) string {
	label := strings.Join(strings.Fields(strings.ReplaceAll(key, "_", " ")), " ")
	if label == "" {
		return ""
	}
	return strings.ToUpper(label[:1]) + label[1:]
}

func fieldSummary(spec database.EntryType, values map[string]string) string {
	if !spec.ShowFields {
		return ""
	}
	var b strings.Builder
	for _, key := range sortedKeys(spec.Fields) {
		value := strings.Join(strings.Fields(values[key]), " ")
		if value == "" {
			continue
		}
		fmt.Fprintf(&b, "**%s:** ", fieldLabel(key))
		if spec.Fields[key] == "url" && !strings.ContainsAny(value, "<> ") &&
			(strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "http://")) {
			fmt.Fprintf(&b, "<%s>", value)
		} else {
			for i := 0; i < len(value); i++ {
				if util.IsPunct(value[i]) {
					b.WriteByte('\\')
				}
				b.WriteByte(value[i])
			}
		}
		b.WriteString("  \n")
	}
	if b.Len() > 0 {
		b.WriteByte('\n')
	}
	return b.String()
}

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
	if _, exists := src.Types[name]; exists && r.FormValue("create") == "on" {
		return fmt.Errorf("%s already exists. Choose a different name", fieldLabel(name))
	}
	spec := database.EntryType{
		Archive: r.FormValue("archive") == "on", Feed: r.FormValue("feed") == "on", Search: r.FormValue("search") == "on",
		ShowFields: r.FormValue("show_fields") == "on",
		Starter:    strings.ReplaceAll(r.FormValue("starter"), "\r\n", "\n"),
		Prefix:     strings.Trim(r.FormValue("prefix"), "/ "), Layout: r.FormValue("template"), Fields: map[string]string{},
	}
	for _, pair := range commaList(r.FormValue("fields")) {
		key, kind, _ := strings.Cut(pair, ":")
		if spec.Fields[key] != "" {
			return fmt.Errorf("duplicate field: %s", key)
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
