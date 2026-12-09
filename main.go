package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"net/mail"
	"os"
	"os/signal"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	webpush "github.com/SherClockHolmes/webpush-go"
	"github.com/yankeguo/airmx/internal/maildir"
	"github.com/yankeguo/airmx/internal/push"
	"github.com/yankeguo/airmx/internal/smtpserver"
	"github.com/yankeguo/airmx/internal/web"
	"golang.org/x/crypto/bcrypt"
)

// assetVersion is injected at build time via
// -ldflags "-X main.assetVersion=$(git rev-parse --short HEAD)" and appended
// to static asset URLs for cache busting.
var assetVersion string

func main() {
	log.SetFlags(log.LstdFlags | log.Lshortfile)

	if len(os.Args) > 1 && os.Args[1] == "hashpw" {
		cmdHashpw(os.Args[2:])
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "genpushkey" {
		cmdGenpushkey()
		return
	}

	configPath := flag.String("config", "config.yaml", "path to YAML config file")
	flag.Parse()

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	store := maildir.New(cfg.DataDir)

	var pushSvc *push.Service
	if cfg.Web.Push != nil {
		pushSvc, err = push.New(
			filepath.Join(cfg.DataDir, "push_subscriptions.json"),
			cfg.Web.Push.VapidPublicKey,
			cfg.Web.Push.VapidPrivateKey,
			"mailto:postmaster@"+cfg.Domain,
		)
		if err != nil {
			log.Fatalf("push: %v", err)
		}
		log.Printf("push: web push enabled (%d subscriptions)", pushSvc.Count())
	}

	var (
		pushWG    sync.WaitGroup
		onDeliver func(raw []byte)
	)
	if pushSvc != nil {
		onDeliver = func(raw []byte) {
			pushWG.Add(1)
			go func() {
				defer pushWG.Done()
				notifyPush(pushSvc, raw)
			}()
		}
	}

	smtpSrv, err := smtpserver.New(cfg.SMTPListen, smtpserver.Options{
		Domain:           cfg.Domain,
		Policy:           cfg.Policy,
		AcceptsRecipient: cfg.AcceptsRecipient,
		Store:            store,
		TLSCertDir:       cfg.TLSCertDir,
		OnDeliver:        onDeliver,
	})
	if err != nil {
		log.Fatalf("smtp: %v", err)
	}
	webSrv := web.New(store, cfg.Web.Username, cfg.Web.PasswordBcrypt, pushSvc, assetVersion)

	errCh := make(chan error, 2)
	go func() {
		if err := smtpSrv.ListenAndServe(); err != nil {
			errCh <- fmt.Errorf("smtp: %w", err)
		}
	}()
	go func() {
		if err := webSrv.ListenAndServe(cfg.WebListen); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- fmt.Errorf("web: %w", err)
		}
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case err := <-errCh:
		log.Fatalf("server exited: %v", err)
	case sig := <-sigCh:
		log.Printf("received %v, shutting down", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			if err := smtpSrv.Shutdown(ctx); err != nil {
				log.Printf("smtp shutdown: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			if err := webSrv.Shutdown(ctx); err != nil {
				log.Printf("web shutdown: %v", err)
			}
		}()
		wg.Wait()
		pushDone := make(chan struct{})
		go func() {
			defer close(pushDone)
			pushWG.Wait()
		}()
		select {
		case <-pushDone:
		case <-ctx.Done():
			log.Printf("push shutdown: timed out waiting for notifications")
		}
	}
}

// cmdHashpw prints a bcrypt hash for use as web.password_bcrypt.
func cmdHashpw(args []string) {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: airmx hashpw <password>")
		os.Exit(2)
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(args[0]), bcrypt.DefaultCost)
	if err != nil {
		log.Fatalf("hashpw: %v", err)
	}
	fmt.Println(string(hash))
}

// cmdGenpushkey prints a fresh VAPID key pair for use as web.push.
func cmdGenpushkey() {
	priv, pub, err := webpush.GenerateVAPIDKeys()
	if err != nil {
		log.Fatalf("genpushkey: %v", err)
	}
	fmt.Printf("vapid_public_key: %q\nvapid_private_key: %q\n", pub, priv)
}

// notifyPush sends a Web Push notification for a freshly delivered message,
// with the sender and subject as the body (best-effort header decoding,
// including non-UTF-8 charsets like GB2312/GBK/Big5).
func notifyPush(svc *push.Service, raw []byte) {
	var from, subject string
	if msg, err := mail.ReadMessage(bytes.NewReader(raw)); err == nil {
		subject = maildir.DecodeHeader(msg.Header.Get("Subject"))
		from = maildir.FormatAddress(msg.Header.Get("From"))
	}
	body := from
	if subject != "" {
		if body != "" {
			body += "\n"
		}
		body += subject
	}
	svc.Notify("新邮件", "New mail", body)
}
