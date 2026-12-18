package main

import (
	"context"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/lhl-java/homm3-server-platform/game-ext/internal/api"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/config"
	"github.com/lhl-java/homm3-server-platform/game-ext/internal/store"
)

func main() {
	backupOut := flag.String("backup", "", "write compacted snapshot backup to this path and exit")
	restoreIn := flag.String("restore", "", "restore snapshot from this backup file and exit")
	flag.Parse()

	cfg := config.LoadFromEnv()
	st, err := store.OpenWAL(cfg.DataDir)
	if err != nil {
		log.Fatalf("open wal store failed: %v", err)
	}

	if *backupOut != "" {
		if err := st.BackupTo(*backupOut); err != nil {
			log.Fatalf("backup failed: %v", err)
		}
		log.Printf("backup written to %s", *backupOut)
		return
	}
	if *restoreIn != "" {
		if err := st.RestoreFrom(*restoreIn); err != nil {
			log.Fatalf("restore failed: %v", err)
		}
		log.Printf("restored snapshot from %s", *restoreIn)
		return
	}

	srv, err := api.NewServer(cfg, st)
	if err != nil {
		log.Fatalf("init platform server failed: %v", err)
	}

	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		log.Printf("homm3 platform game-ext listening on %s (auth=%s pay=%s ad=%v)", cfg.HTTPAddr, cfg.AuthMode, cfg.PayMode, cfg.AdRewardEnabled)
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http server error: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(ctx)
	_ = st.Compact()
	log.Println("homm3 platform game-ext stopped cleanly")
}
