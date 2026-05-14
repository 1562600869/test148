package main

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"encoding/xml"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Config struct {
	Root     string
	Port     int
	Username string
	Password string
}

type Lock struct {
	Token     string
	Type      string
	Scope     string
	Owner     string
	Depth     string
	Timeout   time.Time
	CreatedAt time.Time
}

type LockManager struct {
	sync.RWMutex
	locks map[string]*Lock
}

type PropfindRequest struct {
	XMLName xml.Name `xml:"DAV: propfind"`
	Prop    *Prop    `xml:"prop,omitempty"`
	AllProp *string  `xml:"allprop,omitempty"`
}

type Prop struct {
	XMLName xml.Name `xml:"DAV: prop"`
	Items   []string `xml:",any"`
}

type ProppatchRequest struct {
	XMLName xml.Name  `xml:"DAV: propertyupdate"`
	Set     []PatchOp `xml:"set,omitempty"`
	Remove  []PatchOp `xml:"remove,omitempty"`
}

type PatchOp struct {
	Prop map[string]string `xml:"prop,omitempty"`
}

type MultiStatus struct {
	XMLName   xml.Name   `xml:"D:multistatus"`
	XmlnsD    string     `xml:"xmlns:D,attr"`
	Responses []Response `xml:"D:response"`
}

type Response struct {
	Href     string   `xml:"D:href"`
	Propstat Propstat `xml:"D:propstat"`
}

type Propstat struct {
	Prop   PropValue `xml:"D:prop"`
	Status string    `xml:"D:status"`
}

type PropValue struct {
	ResourceType     *ResourceType  `xml:"D:resourcetype,omitempty"`
	GetContentLength string         `xml:"D:getcontentlength,omitempty"`
	GetLastModified  string         `xml:"D:getlastmodified,omitempty"`
	GetContentType   string         `xml:"D:getcontenttype,omitempty"`
	DisplayName      string         `xml:"D:displayname,omitempty"`
	LockDiscovery    *LockDiscovery `xml:"D:lockdiscovery,omitempty"`
}

type ResourceType struct {
	Collection *string `xml:"D:collection,omitempty"`
}

type LockInfo struct {
	XMLName xml.Name `xml:"lockinfo"`
	LockScope struct {
		Exclusive *string `xml:"exclusive,omitempty"`
		Shared    *string `xml:"shared,omitempty"`
	} `xml:"lockscope"`
	LockType struct {
		Write *string `xml:"write,omitempty"`
	} `xml:"locktype"`
	Owner string `xml:"owner,omitempty"`
}

type LockDiscovery struct {
	XMLName    xml.Name     `xml:"D:lockdiscovery"`
	XmlnsD     string       `xml:"xmlns:D,attr"`
	ActiveLock []ActiveLock `xml:"D:activelock,omitempty"`
}

type ActiveLock struct {
	LockScope struct {
		Exclusive *string `xml:"D:exclusive,omitempty"`
		Shared    *string `xml:"D:shared,omitempty"`
	} `xml:"D:lockscope"`
	LockType struct {
		Write *string `xml:"D:write,omitempty"`
	} `xml:"D:locktype"`
	Depth   string `xml:"D:depth"`
	Owner   string `xml:"D:owner,omitempty"`
	Timeout string `xml:"D:timeout"`
	LockToken struct {
		Href string `xml:"D:href"`
	} `xml:"D:locktoken"`
}

func NewLockManager() *LockManager {
	return &LockManager{
		locks: make(map[string]*Lock),
	}
}

func (lm *LockManager) CreateLock(path, scope, owner, depth string, timeout time.Duration) *Lock {
	lm.Lock()
	defer lm.Unlock()
	
	token := generateLockToken()
	lock := &Lock{
		Token:     token,
		Type:      "write",
		Scope:     scope,
		Owner:     owner,
		Depth:     depth,
		Timeout:   time.Now().Add(timeout),
		CreatedAt: time.Now(),
	}
	lm.locks[path] = lock
	return lock
}

func (lm *LockManager) GetLock(path string) *Lock {
	lm.RLock()
	defer lm.RUnlock()
	
	lock, exists := lm.locks[path]
	if exists && lock.Timeout.After(time.Now()) {
		return lock
	}
	return nil
}

func (lm *LockManager) RemoveLock(path, token string) bool {
	lm.Lock()
	defer lm.Unlock()
	
	lock, exists := lm.locks[path]
	if exists && lock.Token == token {
		delete(lm.locks, path)
		return true
	}
	return false
}

func (lm *LockManager) CleanupExpired() {
	lm.Lock()
	defer lm.Unlock()
	
	now := time.Now()
	for path, lock := range lm.locks {
		if lock.Timeout.Before(now) {
			delete(lm.locks, path)
		}
	}
}

func generateLockToken() string {
	b := make([]byte, 16)
	rand.Read(b)
	hash := md5.Sum(append(b, []byte(time.Now().String())...))
	return "opaquelocktoken:" + hex.EncodeToString(hash[:])
}

func formatTime(t time.Time) string {
	return t.UTC().Format(time.RFC1123)
}

func getMimeType(path string) string {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".html", ".htm":
		return "text/html"
	case ".css":
		return "text/css"
	case ".js":
		return "application/javascript"
	case ".json":
		return "application/json"
	case ".xml":
		return "application/xml"
	case ".txt":
		return "text/plain"
	case ".jpg", ".jpeg":
		return "image/jpeg"
	case ".png":
		return "image/png"
	case ".gif":
		return "image/gif"
	case ".pdf":
		return "application/pdf"
	case ".zip":
		return "application/zip"
	default:
		return "application/octet-stream"
	}
}

func escapeXML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	s = strings.ReplaceAll(s, "'", "&apos;")
	return s
}

type WebDAVHandler struct {
	config      *Config
	lockManager *LockManager
}

func NewWebDAVHandler(config *Config) *WebDAVHandler {
	return &WebDAVHandler{
		config:      config,
		lockManager: NewLockManager(),
	}
}

func (h *WebDAVHandler) basicAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username, password, ok := r.BasicAuth()
		if !ok || username != h.config.Username || password != h.config.Password {
			w.Header().Set("WWW-Authenticate", `Basic realm="WebDAV"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		next(w, r)
	}
}

func (h *WebDAVHandler) getRealPath(urlPath string) string {
	cleanPath := filepath.Clean(urlPath)
	if !strings.HasPrefix(cleanPath, string(filepath.Separator)) {
		cleanPath = string(filepath.Separator) + cleanPath
	}
	return filepath.Join(h.config.Root, cleanPath)
}

func (h *WebDAVHandler) setCommonHeaders(w http.ResponseWriter) {
	w.Header().Set("DAV", "1,2")
	w.Header().Set("MS-Author-Via", "DAV")
	w.Header().Set("Allow", "GET, PUT, DELETE, MKCOL, COPY, MOVE, PROPFIND, PROPPATCH, LOCK, UNLOCK, OPTIONS, HEAD")
	w.Header().Set("Accept-Ranges", "bytes")
}

func (h *WebDAVHandler) handleOptions(w http.ResponseWriter, r *http.Request) {
	h.setCommonHeaders(w)
	w.WriteHeader(http.StatusOK)
}

func (h *WebDAVHandler) handleHead(w http.ResponseWriter, r *http.Request) {
	realPath := h.getRealPath(r.URL.Path)
	info, err := os.Stat(realPath)
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	if info.IsDir() {
		w.Header().Set("Content-Type", "httpd/unix-directory")
	} else {
		w.Header().Set("Content-Type", getMimeType(realPath))
		w.Header().Set("Content-Length", fmt.Sprintf("%d", info.Size()))
	}
	w.Header().Set("Last-Modified", formatTime(info.ModTime()))
	h.setCommonHeaders(w)
	w.WriteHeader(http.StatusOK)
}

func (h *WebDAVHandler) handleGet(w http.ResponseWriter, r *http.Request) {
	realPath := h.getRealPath(r.URL.Path)
	info, err := os.Stat(realPath)
	if err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	
	if info.IsDir() {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, "<html><body><h1>%s</h1><ul>", escapeXML(r.URL.Path))
		entries, _ := os.ReadDir(realPath)
		for _, entry := range entries {
			name := entry.Name()
			link := filepath.Join(r.URL.Path, name)
			if entry.IsDir() {
				name += "/"
				link += "/"
			}
			fmt.Fprintf(w, "<li><a href=\"%s\">%s</a></li>", escapeXML(link), escapeXML(name))
		}
		fmt.Fprint(w, "</ul></body></html>")
		return
	}
	
	file, err := os.Open(realPath)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer file.Close()
	
	w.Header().Set("Content-Type", getMimeType(realPath))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", info.Size()))
	w.Header().Set("Last-Modified", formatTime(info.ModTime()))
	h.setCommonHeaders(w)
	w.WriteHeader(http.StatusOK)
	io.Copy(w, file)
}

func (h *WebDAVHandler) handlePut(w http.ResponseWriter, r *http.Request) {
	realPath := h.getRealPath(r.URL.Path)
	dir := filepath.Dir(realPath)
	
	if err := os.MkdirAll(dir, 0755); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	
	file, err := os.Create(realPath)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	defer file.Close()
	
	if _, err := io.Copy(file, r.Body); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	
	h.setCommonHeaders(w)
	w.WriteHeader(http.StatusCreated)
}

func (h *WebDAVHandler) handleDelete(w http.ResponseWriter, r *http.Request) {
	realPath := h.getRealPath(r.URL.Path)
	if _, err := os.Stat(realPath); err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	
	if err := os.RemoveAll(realPath); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	
	h.setCommonHeaders(w)
	w.WriteHeader(http.StatusNoContent)
}

func (h *WebDAVHandler) handleMkcol(w http.ResponseWriter, r *http.Request) {
	realPath := h.getRealPath(r.URL.Path)
	if _, err := os.Stat(realPath); err == nil {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	
	dir := filepath.Dir(realPath)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		http.Error(w, "Conflict", http.StatusConflict)
		return
	}
	
	if err := os.Mkdir(realPath, 0755); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	
	h.setCommonHeaders(w)
	w.WriteHeader(http.StatusCreated)
}

func (h *WebDAVHandler) handleCopy(w http.ResponseWriter, r *http.Request) {
	srcPath := h.getRealPath(r.URL.Path)
	destURL := r.Header.Get("Destination")
	if destURL == "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	
	if strings.HasPrefix(destURL, "http://") || strings.HasPrefix(destURL, "https://") {
		if idx := strings.Index(destURL[8:], "/"); idx != -1 {
			destURL = destURL[8+idx:]
		}
	}
	
	destPath := h.getRealPath(destURL)
	overwriteHeader := strings.ToUpper(r.Header.Get("Overwrite"))
	overwrite := overwriteHeader != "F"
	depth := r.Header.Get("Depth")
	if depth == "" {
		depth = "infinity"
	}
	
	if _, err := os.Stat(srcPath); os.IsNotExist(err) {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	
	_, destExists := os.Stat(destPath)
	if destExists == nil && !overwrite {
		http.Error(w, "Precondition Failed", http.StatusPreconditionFailed)
		return
	}
	
	srcInfo, _ := os.Stat(srcPath)
	if srcInfo.IsDir() {
		if err := copyDir(srcPath, destPath, depth == "infinity"); err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
	} else {
		if err := copyFile(srcPath, destPath); err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
	}
	
	h.setCommonHeaders(w)
	if destExists == nil {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

func (h *WebDAVHandler) handleMove(w http.ResponseWriter, r *http.Request) {
	srcPath := h.getRealPath(r.URL.Path)
	destURL := r.Header.Get("Destination")
	if destURL == "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	
	if strings.HasPrefix(destURL, "http://") || strings.HasPrefix(destURL, "https://") {
		if idx := strings.Index(destURL[8:], "/"); idx != -1 {
			destURL = destURL[8+idx:]
		}
	}
	
	destPath := h.getRealPath(destURL)
	overwriteHeader := strings.ToUpper(r.Header.Get("Overwrite"))
	overwrite := overwriteHeader != "F"
	
	if _, err := os.Stat(srcPath); os.IsNotExist(err) {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	
	_, destExists := os.Stat(destPath)
	if destExists == nil && !overwrite {
		http.Error(w, "Precondition Failed", http.StatusPreconditionFailed)
		return
	}
	
	if destExists == nil {
		os.RemoveAll(destPath)
	}
	
	parentDir := filepath.Dir(destPath)
	os.MkdirAll(parentDir, 0755)
	
	if err := os.Rename(srcPath, destPath); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	
	h.setCommonHeaders(w)
	if destExists == nil {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

func copyFile(src, dest string) error {
	srcFile, err := os.Open(src)
	if err != nil {
		return err
	}
	defer srcFile.Close()
	
	destFile, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer destFile.Close()
	
	_, err = io.Copy(destFile, srcFile)
	return err
}

func copyDir(src, dest string, recursive bool) error {
	srcInfo, err := os.Stat(src)
	if err != nil {
		return err
	}
	
	if err := os.MkdirAll(dest, srcInfo.Mode()); err != nil {
		return err
	}
	
	entries, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	
	for _, entry := range entries {
		srcEntry := filepath.Join(src, entry.Name())
		destEntry := filepath.Join(dest, entry.Name())
		
		if entry.IsDir() {
			if recursive {
				if err := copyDir(srcEntry, destEntry, recursive); err != nil {
					return err
				}
			}
		} else {
			if err := copyFile(srcEntry, destEntry); err != nil {
				return err
			}
		}
	}
	
	return nil
}

func (h *WebDAVHandler) handlePropfind(w http.ResponseWriter, r *http.Request) {
	realPath := h.getRealPath(r.URL.Path)
	rootInfo, err := os.Stat(realPath)
	if os.IsNotExist(err) {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	
	depth := r.Header.Get("Depth")
	if depth == "" {
		depth = "infinity"
	}
	
	var req PropfindRequest
	body, _ := io.ReadAll(r.Body)
	if len(body) > 0 {
		xml.Unmarshal(body, &req)
	}
	
	multiStatus := MultiStatus{XmlnsD: "DAV:"}
	
	rootRelPath, _ := filepath.Rel(h.config.Root, realPath)
	rootRelPath = "/" + filepath.ToSlash(rootRelPath)
	if rootInfo.IsDir() && !strings.HasSuffix(rootRelPath, "/") {
		rootRelPath += "/"
	}
	rootDepth := strings.Count(rootRelPath, "/") - 1
	
	err = filepath.Walk(realPath, func(path string, fi os.FileInfo, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		
		relPath, _ := filepath.Rel(h.config.Root, path)
		relPath = "/" + filepath.ToSlash(relPath)
		if fi.IsDir() && !strings.HasSuffix(relPath, "/") {
			relPath += "/"
		}
		
		currentDepth := strings.Count(relPath, "/") - 1
		depthDiff := currentDepth - rootDepth
		
		if depth == "0" && depthDiff > 0 {
			if fi.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if depth == "1" && depthDiff > 1 {
			if fi.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		
		propValue := PropValue{
			DisplayName: fi.Name(),
		}
		
		if fi.IsDir() {
			propValue.ResourceType = &ResourceType{Collection: new(string)}
		} else {
			propValue.GetContentLength = fmt.Sprintf("%d", fi.Size())
			propValue.GetContentType = getMimeType(path)
		}
		propValue.GetLastModified = formatTime(fi.ModTime())
		
		resp := Response{
			Href: escapeXML(relPath),
			Propstat: Propstat{
				Prop:   propValue,
				Status: "HTTP/1.1 200 OK",
			},
		}
		multiStatus.Responses = append(multiStatus.Responses, resp)
		
		return nil
	})
	
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	h.setCommonHeaders(w)
	w.WriteHeader(207)
	
	xmlBytes, _ := xml.MarshalIndent(multiStatus, "", "  ")
	w.Write([]byte(xml.Header))
	w.Write(xmlBytes)
}

func (h *WebDAVHandler) handleProppatch(w http.ResponseWriter, r *http.Request) {
	realPath := h.getRealPath(r.URL.Path)
	if _, err := os.Stat(realPath); os.IsNotExist(err) {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}
	
	relPath := r.URL.Path
	multiStatus := MultiStatus{
		XmlnsD: "DAV:",
		Responses: []Response{
			{
				Href: escapeXML(relPath),
				Propstat: Propstat{
					Prop:   PropValue{},
					Status: "HTTP/1.1 200 OK",
				},
			},
		},
	}
	
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	h.setCommonHeaders(w)
	w.WriteHeader(207)
	
	xmlBytes, _ := xml.MarshalIndent(multiStatus, "", "  ")
	w.Write([]byte(xml.Header))
	w.Write(xmlBytes)
}

func (h *WebDAVHandler) handleLock(w http.ResponseWriter, r *http.Request) {
	realPath := h.getRealPath(r.URL.Path)
	timeout := time.Second * 300
	
	timeoutHeader := r.Header.Get("Timeout")
	if timeoutHeader != "" && strings.HasPrefix(timeoutHeader, "Second-") {
		if seconds, err := strconv.Atoi(strings.TrimPrefix(timeoutHeader, "Second-")); err == nil {
			timeout = time.Second * time.Duration(seconds)
		}
	}
	
	depth := r.Header.Get("Depth")
	if depth == "" {
		depth = "infinity"
	}
	
	existingLock := h.lockManager.GetLock(r.URL.Path)
	
	var lockInfo LockInfo
	body, _ := io.ReadAll(r.Body)
	if len(body) > 0 {
		xml.Unmarshal(body, &lockInfo)
	}
	
	scope := "exclusive"
	if lockInfo.LockScope.Shared != nil {
		scope = "shared"
	}
	
	if existingLock != nil && existingLock.Scope != "shared" {
		w.WriteHeader(http.StatusLocked)
		return
	}
	
	lock := h.lockManager.CreateLock(r.URL.Path, scope, lockInfo.Owner, depth, timeout)
	
	activeLock := ActiveLock{}
	activeLock.Depth = lock.Depth
	activeLock.Owner = lock.Owner
	activeLock.Timeout = fmt.Sprintf("Second-%d", int(timeout.Seconds()))
	activeLock.LockToken.Href = lock.Token
	activeLock.LockType.Write = new(string)
	if lock.Scope == "exclusive" {
		activeLock.LockScope.Exclusive = new(string)
	} else {
		activeLock.LockScope.Shared = new(string)
	}
	
	lockDiscovery := &LockDiscovery{
		ActiveLock: []ActiveLock{activeLock},
	}
	
	multiStatus := MultiStatus{
		XmlnsD: "DAV:",
		Responses: []Response{
			{
				Href: escapeXML(r.URL.Path),
				Propstat: Propstat{
					Prop: PropValue{
						LockDiscovery: lockDiscovery,
					},
					Status: "HTTP/1.1 200 OK",
				},
			},
		},
	}
	
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Lock-Token", "<"+lock.Token+">")
	h.setCommonHeaders(w)
	
	if _, err := os.Stat(realPath); os.IsNotExist(err) {
		file, err := os.Create(realPath)
		if err == nil {
			file.Close()
		}
		w.WriteHeader(http.StatusCreated)
	} else {
		w.WriteHeader(http.StatusOK)
	}
	
	xmlBytes, _ := xml.MarshalIndent(multiStatus, "", "  ")
	w.Write([]byte(xml.Header))
	w.Write(xmlBytes)
}

func (h *WebDAVHandler) handleUnlock(w http.ResponseWriter, r *http.Request) {
	lockToken := r.Header.Get("Lock-Token")
	if lockToken == "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	
	lockToken = strings.Trim(lockToken, "<>")
	
	if h.lockManager.RemoveLock(r.URL.Path, lockToken) {
		h.setCommonHeaders(w)
		w.WriteHeader(http.StatusNoContent)
	} else {
		http.Error(w, "Conflict", http.StatusConflict)
	}
}

func (h *WebDAVHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.basicAuth(func(w http.ResponseWriter, r *http.Request) {
		h.setCommonHeaders(w)
		
		switch r.Method {
		case "OPTIONS":
			h.handleOptions(w, r)
		case "HEAD":
			h.handleHead(w, r)
		case "GET":
			h.handleGet(w, r)
		case "PUT":
			h.handlePut(w, r)
		case "DELETE":
			h.handleDelete(w, r)
		case "MKCOL":
			h.handleMkcol(w, r)
		case "COPY":
			h.handleCopy(w, r)
		case "MOVE":
			h.handleMove(w, r)
		case "PROPFIND":
			h.handlePropfind(w, r)
		case "PROPPATCH":
			h.handleProppatch(w, r)
		case "LOCK":
			h.handleLock(w, r)
		case "UNLOCK":
			h.handleUnlock(w, r)
		default:
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		}
	})(w, r)
}

func main() {
	config := &Config{}
	
	flag.StringVar(&config.Root, "root", "./files", "Root directory for file storage")
	flag.IntVar(&config.Port, "port", 8080, "Server port")
	flag.StringVar(&config.Username, "user", "admin", "Basic auth username")
	flag.StringVar(&config.Password, "pass", "123", "Basic auth password")
	flag.Parse()
	
	absRoot, err := filepath.Abs(config.Root)
	if err != nil {
		log.Fatalf("Failed to get absolute path: %v", err)
	}
	config.Root = absRoot
	
	if err := os.MkdirAll(config.Root, 0755); err != nil {
		log.Fatalf("Failed to create root directory: %v", err)
	}
	
	handler := NewWebDAVHandler(config)
	
	go func() {
		for {
			time.Sleep(time.Minute)
			handler.lockManager.CleanupExpired()
		}
	}()
	
	addr := fmt.Sprintf(":%d", config.Port)
	log.Printf("WebDAV server starting on %s", addr)
	log.Printf("Root directory: %s", config.Root)
	log.Printf("Username: %s", config.Username)
	log.Fatal(http.ListenAndServe(addr, handler))
}
