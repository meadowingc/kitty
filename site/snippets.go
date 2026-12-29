package site

import (
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"kitty/database"
	"net/http"
	"strings"

	"github.com/arnodel/golua/lib/base"
	"github.com/arnodel/golua/lib/mathlib"
	"github.com/arnodel/golua/lib/packagelib"
	"github.com/arnodel/golua/lib/stringlib"
	"github.com/arnodel/golua/lib/tablelib"
	rt "github.com/arnodel/golua/runtime"
)

func updateSnippets(r *http.Request, src *database.Source) error {
	src.Lua = r.FormValue("lua") == "on"
	src.JavaScript = r.FormValue("javascript") == "on"
	src.Script = r.FormValue("script")
	if len(src.Script) > 128<<10 {
		return errors.New("keep the site script below 128 KiB")
	}
	if src.Snippets == nil {
		src.Snippets = map[string]string{}
	}
	for name := range src.Snippets {
		if r.FormValue("remove_"+name) == "on" {
			delete(src.Snippets, name)
		} else if r.PostForm.Has("snippet_" + name) {
			src.Snippets[name] = r.FormValue("snippet_" + name)
		}
	}
	name := strings.TrimSpace(r.FormValue("name"))
	if name != "" || r.FormValue("code") != "" {
		if _, exists := src.Snippets[name]; exists {
			return errors.New("edit the existing snippet above instead")
		}
		src.Snippets[name] = r.FormValue("code")
	}
	return validateSnippets(*src)
}

func validateSnippets(src database.Source) error {
	total := 0
	for name, body := range src.Snippets {
		total += len(body)
		if !fieldName.MatchString(name) || strings.TrimSpace(body) == "" {
			return errors.New("give each snippet a lowercase name and a Lua function body")
		}
	}
	if len(src.Snippets) > 32 || total > 64<<10 {
		return errors.New("use at most 32 snippets and 64 KiB of Lua")
	}
	if len(src.Snippets) > 0 {
		vm := rt.New(io.Discard)
		defer vm.Close(nil)
		return runLimited(vm, func() error {
			for _, name := range sortedKeys(src.Snippets) {
				if _, _, err := vm.CompileLuaChunk("snippets/"+name+".lua", []byte("return function(args)\n"+src.Snippets[name]+"\nend")); err != nil {
					return err
				}
			}
			return nil
		})
	}
	return nil
}

func runLimited(vm *rt.Runtime, f func() error) (err error) {
	defer func() {
		if recover() != nil {
			err = errors.New("failed to evaluate Lua")
		}
	}()
	def := rt.RuntimeContextDef{HardLimits: rt.RuntimeResources{Cpu: 2_000_000, Memory: 12 << 20, Millis: 150}, RequiredFlags: rt.ComplyIoSafe | rt.ComplyMemSafe | rt.ComplyCpuSafe | rt.ComplyTimeSafe}
	ctx, err := vm.MainThread().CallContext(def, f)
	if ctx.Status() == rt.StatusKilled {
		return errors.New("exceeded the Lua CPU, memory or time limit")
	}
	return err
}

// Compile only authored tags. Text lives in a separate table, so neither
// Markdown nor values returned by snippets can become a second Lua program.
func luaProgram(body string) (string, []string, error) {
	protected := protectedText(body)
	var code strings.Builder
	var literals []string
	literal := func(s string) {
		if s == "" {
			return
		}
		literals = append(literals, s)
		fmt.Fprintf(&code, " emit(literals[%d]);", len(literals))
		code.WriteString(strings.Repeat("\n", strings.Count(s, "\n")))
	}
	start := 0
	for i := 0; i < len(body)-1; i++ {
		if protected[i] || body[i:i+2] != "<%" {
			continue
		}
		literal(body[start:i])
		if strings.HasPrefix(body[i:], "<%%") {
			literal("<%")
			i += 2
			start = i + 1
			continue
		}
		end := strings.Index(body[i+2:], "%>")
		if end < 0 {
			return "", nil, fmt.Errorf("line %d: missing %%>", 1+strings.Count(body[:i], "\n"))
		}
		tag := body[i+2 : i+2+end]
		if expr, ok := strings.CutPrefix(tag, "="); ok {
			code.WriteString(" emit(" + expr + ");")
		} else {
			code.WriteString(" " + tag + " ")
		}
		i += 3 + end
		start = i + 1
	}
	literal(body[start:])
	if code.Len() > 256<<10 || len(literals) > 2048 {
		return "", nil, errors.New("too many Lua tags")
	}
	return code.String(), literals, nil
}

const helpers = `
local result, active = "", {}
function emit(v)
  if v == nil then return end
  v = tostring(v)
  if #result + #v > 524288 then error("template output exceeds 512 KiB") end
  result = result .. v
end
function output() return result end
function json_script(v) script_data = v; return "" end
function posts(opts)
  opts = opts or {}
  local count, list = 0, {}
  for _,p in ipairs(site.entries) do
    if count >= (opts.limit or 5) then break end
    local match = not opts.tag
    for _,tag in ipairs(p.tags) do if tag == opts.tag then match = true end end
    if p.archived and match then
      count = count + 1
      list[count] = p.link
    end
  end
  return table.concat(list, "\n\n")
end
function archive() return posts{limit=#site.entries} end
function register(name, fn)
  snippets[name] = function(args)
    if active[name] then error("recursive snippet: "..name) end
    active[name] = true
    local result = fn(args or {})
    active[name] = nil
    return result
  end
end
`

func luaStrings(vm *rt.Runtime, values []string) rt.Value {
	t := vm.NewTable()
	for i, v := range values {
		vm.SetTable(t, rt.IntValue(int64(i+1)), rt.StringValue(v))
	}
	return rt.TableValue(t)
}

func wordCount(body string) int {
	if !strings.Contains(body, "<%") {
		return len(strings.Fields(body))
	}
	_, literals, err := luaProgram(body)
	if err != nil {
		return len(strings.Fields(body))
	}
	return len(strings.Fields(strings.Join(literals, " ")))
}

func luaEntry(vm *rt.Runtime, src database.Source, r *database.Revision) rt.Value {
	t := vm.NewTable()
	words := wordCount(r.Body)
	vm.SetEnv(t, "word_count", rt.IntValue(int64(words)))
	vm.SetEnv(t, "reading_time", rt.IntValue(int64((words+199)/200)))
	vm.SetEnv(t, "title", rt.StringValue(r.Title))
	vm.SetEnv(t, "path", rt.StringValue(r.Path))
	vm.SetEnv(t, "permalink", rt.StringValue(permalink(r.ID)))
	vm.SetEnv(t, "type", rt.StringValue(r.Type))
	vm.SetEnv(t, "tags", luaStrings(vm, r.Tags))
	vm.SetEnv(t, "archived", rt.BoolValue(src.Types[r.Type].Archive))
	vm.SetEnv(t, "link", rt.StringValue("["+markdownEscape.Replace(r.Title)+"](/"+r.Path+"/)"))
	fields := vm.NewTable()
	for k, v := range r.Fields {
		vm.SetEnv(fields, k, rt.StringValue(v))
	}
	vm.SetEnv(t, "fields", rt.TableValue(fields))
	return rt.TableValue(t)
}

func templateEnv(vm *rt.Runtime) *rt.Table {
	env := vm.NewTable()
	copyFunctions := func(dst, src *rt.Table, names string) {
		for _, key := range strings.Fields(names) {
			vm.SetEnv(dst, key, src.Get(rt.StringValue(key)))
		}
	}
	copyFunctions(env, vm.GlobalEnv(), "assert error ipairs pairs next select tonumber tostring type")
	load := func(loader packagelib.Loader, names string) {
		raw, _ := loader.Load(vm)
		safe := vm.NewTable()
		copyFunctions(safe, raw.AsTable(), names)
		vm.SetEnv(env, loader.Name, rt.TableValue(safe))
		if loader.Name == "string" {
			meta := vm.NewTable()
			vm.SetEnv(meta, "__index", rt.TableValue(safe))
			vm.SetStringMeta(meta)
		}
	}
	load(stringlib.LibLoader, "len lower upper reverse sub find match gsub")
	load(tablelib.LibLoader, "concat insert remove sort")
	load(mathlib.LibLoader, "ceil floor min max abs sqrt")
	return env
}

func expandLua(src database.Source, rows []*database.Revision, r *database.Revision, body string) (result string, data template.JS, err error) {
	program, literals, err := luaProgram(body)
	if err != nil {
		return "", "", err
	}
	vm := rt.New(io.Discard)
	defer vm.Close(&err)
	base.Load(vm)
	err = runLimited(vm, func() error {
		env := templateEnv(vm)
		vm.SetEnv(env, "literals", luaStrings(vm, literals))
		vm.SetEnv(env, "snippets", rt.TableValue(vm.NewTable()))
		vm.SetEnv(env, "entry", luaEntry(vm, src, r))
		site, entries := vm.NewTable(), vm.NewTable()
		var words, posts int64
		for i, item := range rows {
			if src.Types[item.Type].Archive {
				posts++
			}
			row := luaEntry(vm, src, item)
			words += row.AsTable().Get(rt.StringValue("word_count")).AsInt()
			vm.SetTable(entries, rt.IntValue(int64(i+1)), row)
		}
		vm.SetEnv(site, "post_count", rt.IntValue(posts))
		vm.SetEnv(site, "word_count", rt.IntValue(words))
		vm.SetEnv(site, "entry_count", rt.IntValue(int64(len(rows))))
		vm.SetEnv(site, "entries", rt.TableValue(entries))
		vm.SetEnv(site, "title", rt.StringValue(src.Title))
		vm.SetEnv(env, "site", rt.TableValue(site))
		run := func(name, code string) error {
			chunk, err := vm.CompileAndLoadLuaChunk(name, []byte(code), rt.TableValue(env))
			if err != nil {
				return err
			}
			_, err = rt.Call1(vm.MainThread(), rt.FunctionValue(chunk))
			return err
		}
		if err := run("Kitty", helpers); err != nil {
			return err
		}
		for _, name := range sortedKeys(src.Snippets) {
			if err := run("snippets/"+name+".lua", `register("`+name+`",function(args) `+src.Snippets[name]+"\nend)"); err != nil {
				return err
			}
		}
		if err := run(r.Path+".md", program); err != nil {
			return err
		}
		v, err := rt.Call1(vm.MainThread(), env.Get(rt.StringValue("output")))
		if err != nil {
			return err
		}
		result, _ = v.TryString()
		if len(result) > 512<<10 {
			return errors.New("template output exceeds 512 KiB")
		}
		if value := env.Get(rt.StringValue("script_data")); src.JavaScript && !value.IsNil() {
			budget := 128 << 10
			obj, err := luaJSON(value, 0, &budget)
			if err != nil {
				return err
			}
			raw, err := json.Marshal(obj)
			if err != nil {
				return err
			}
			data = template.JS(raw)
		}
		return nil
	})
	return
}

func luaJSON(v rt.Value, depth int, budget *int) (any, error) {
	*budget -= 16
	if depth > 12 || *budget < 0 {
		return nil, errors.New("JSON data too large or recursive")
	}
	if t, ok := v.TryTable(); ok {
		var array []any
		obj := map[string]any{}
		for k, val, _ := t.Next(rt.NilValue); !k.IsNil(); k, val, _ = t.Next(k) {
			child, err := luaJSON(val, depth+1, budget)
			if err != nil {
				return nil, err
			}
			if key, ok := k.TryString(); ok {
				*budget -= len(key)
				if *budget < 0 {
					return nil, errors.New("JSON data too large")
				}
				obj[key] = child
			} else if i, ok := k.TryInt(); ok && i == int64(len(array)+1) {
				array = append(array, child)
			} else {
				return nil, errors.New("use string keys or a dense array")
			}
		}
		if len(array) == 0 {
			return obj, nil
		}
		if len(obj) > 0 {
			return nil, errors.New("cannot mix arrays and objects")
		}
		return array, nil
	}
	switch x := v.Interface().(type) {
	case string:
		*budget -= len(x)
		if *budget < 0 {
			return nil, errors.New("JSON data too large")
		}
		return x, nil
	case bool, int64, float64, nil:
		return x, nil
	default:
		return nil, errors.New("expected JSON-compatible data")
	}
}
