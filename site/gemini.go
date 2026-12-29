package site

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"kitty/database"
	"log"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

func NewGeminiListener() (net.Listener, error) {
	addr := os.Getenv("KITTY_GEMINI_ADDR")
	if addr == "" {
		addr = ":19666"
	}
	geminiCertFile := os.Getenv("KITTY_GEMINI_CERT")
	if geminiCertFile == "" {
		geminiCertFile = "cert/gemini_cert.pem"
	}
	geminiKeyFile := os.Getenv("KITTY_GEMINI_KEY")
	if geminiKeyFile == "" {
		geminiKeyFile = "cert/gemini_key.pem"
	}
	requireTLS := false
	if value := os.Getenv("KITTY_REQUIRE_TLS"); value != "" {
		var err error
		requireTLS, err = strconv.ParseBool(value)
		if err != nil {
			return nil, fmt.Errorf("KITTY_REQUIRE_TLS: %w", err)
		}
	}
	// Auto-detect TLS mode: use plaintext only if explicitly set OR if certs don't exist
	certsExist := fileExists(geminiCertFile) && fileExists(geminiKeyFile)
	forcePlaintext := os.Getenv("GEMINI_PLAINTEXT") == "1"
	useTLS := certsExist && !forcePlaintext
	if requireTLS && !useTLS {
		return nil, fmt.Errorf("serving Gemini requires TLS: check certificate paths and GEMINI_PLAINTEXT")
	}
	if !useTLS {
		log.Print("Gemini running in plaintext mode; external TLS termination is required in production")
		return net.Listen("tcp", addr)
	}
	certPair, err := tls.LoadX509KeyPair(geminiCertFile, geminiKeyFile)
	if err != nil {
		return nil, fmt.Errorf("loading Gemini certificate/key: %w", err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{certPair}, MinVersion: tls.VersionTLS12}
	return tls.Listen("tcp", addr, cfg)
}

func ServeGemini(ctx context.Context, ln net.Listener) error {
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	defer ln.Close()
	var requests sync.WaitGroup
	defer requests.Wait()
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accepting Gemini connection: %w", err)
		}
		if err := c.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
			log.Printf("Gemini connection deadline: %v", err)
			c.Close()
			continue
		}
		requests.Add(1)
		go func() {
			defer requests.Done()
			handleGeminiConn(c)
		}()
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Gemini status/meta helpers
func gemStatusLine(code, meta string) string {
	return fmt.Sprintf("%s %s\r\n", code, meta)
}

func writeGemError(conn net.Conn, code, meta string) {
	_, _ = conn.Write([]byte(gemStatusLine(code, meta)))
}

func handleGeminiConn(conn net.Conn) {
	defer func() {
		_ = conn.Close()
	}()

	// Read first line (URL request) up to CRLF or 2048 bytes
	reader := bufio.NewReader(conn)
	var b strings.Builder
	for {
		if b.Len() > 2048 {
			writeGemError(conn, "59", "Request too long")
			return
		}
		ch, err := reader.ReadByte()
		if err != nil {
			writeGemError(conn, "59", "Failed reading request")
			return
		}
		if ch == '\n' {
			break
		}
		if ch != '\r' {
			b.WriteByte(ch)
		}
	}

	reqLine := strings.TrimSpace(b.String())
	if reqLine == "" {
		writeGemError(conn, "59", "Empty request")
		return
	}

	u, err := url.Parse(reqLine)
	if err != nil {
		writeGemError(conn, "59", "Bad URL")
		return
	}

	handle, route, _ := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
	if handle == "" {
		out := "20 text/gemini\r\n# Kitty\n"
		for _, post := range discovery() {
			out += fmt.Sprintf("=> /%s/%s/ %s\n", post.Handle, post.Path, strings.Join(strings.Fields(post.Title), " "))
		}
		io.WriteString(conn, out)
		return
	}
	if !database.ValidHandle(handle) {
		writeGemError(conn, "51", "Not Found")
		return
	}
	var file database.File
	name := "gemini/" + strings.Trim(route, "/")
	image := strings.HasPrefix(route, "media/") && mediaPattern.MatchString(strings.TrimPrefix(route, "media/"))
	if !image {
		if name != "gemini/" {
			name += "/"
		}
		name += "index.gmi"
	}
	if err := database.ActiveSites(database.GetDB()).Joins("JOIN sites ON sites.id=files.site_id").Where("sites.handle=? AND files.name=?", handle, name).First(&file).Error; err != nil {
		writeGemError(conn, "51", "Not Found")
		return
	}
	if image {
		io.WriteString(conn, "20 image/webp\r\n")
		conn.Write(file.Data)
		return
	}
	io.WriteString(conn, "20 text/gemini\r\n"+strings.ReplaceAll(string(file.Data), "\n=> /", "\n=> /"+handle+"/"))
}
