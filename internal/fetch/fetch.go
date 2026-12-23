// Copyright Lu Heng (卢恒), heng.lu
// SPDX-License-Identifier: Apache-2.0

// Package fetch downloads the registries' delegated-extended files of one day.
package fetch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"runningcode/internal/state"
)

// Where the file of a day is: at the registry itself, in its archive, and at
// another registry that mirrors it. Y is the year, D the day. AFRINIC's goes to
// the archive only when the next one comes out.
var sources = map[string][]string{
	"afrinic": {"https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-D",
		"https://ftp.afrinic.net/pub/stats/afrinic/Y/delegated-afrinic-extended-D",
		"https://ftp.ripe.net/pub/stats/afrinic/delegated-afrinic-extended-D",
		"https://ftp.ripe.net/pub/stats/afrinic/Y/delegated-afrinic-extended-D"},
	"apnic": {"https://ftp.apnic.net/stats/apnic/Y/delegated-apnic-extended-D.gz",
		"https://ftp.ripe.net/pub/stats/apnic/Y/delegated-apnic-extended-D.gz"},
	"arin": {"https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-D",
		"https://ftp.arin.net/pub/stats/arin/archive/Y/delegated-arin-extended-D.gz",
		"https://ftp.ripe.net/pub/stats/arin/delegated-arin-extended-D"},
	"lacnic": {"https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-D",
		"https://ftp.lacnic.net/pub/stats/lacnic/archive/Y/delegated-lacnic-extended-D",
		"https://ftp.ripe.net/pub/stats/lacnic/delegated-lacnic-extended-D"},
	"ripencc": {"https://ftp.ripe.net/pub/stats/ripencc/Y/delegated-ripencc-extended-D.bz2",
		"https://ftp.lacnic.net/pub/stats/ripencc/Y/delegated-ripencc-extended-D.bz2"},
}

// Day downloads the five files of a day into dir, as the registries store them,
// and checks that each is intact. It returns one error per file it could not get.
func Day(ctx context.Context, date, dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	var wg sync.WaitGroup
	errs := make([]error, len(state.Registries))
	for i, r := range state.Registries {
		wg.Go(func() {
			if err := one(ctx, r, date, dir); err != nil {
				errs[i] = fmt.Errorf("%s: %w", r, err)
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}

func one(ctx context.Context, registry, date, dir string) error {
	var failed error
	for attempt := range 4 {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Duration(attempt*attempt) * 5 * time.Second):
			}
		}
		for _, u := range sources[registry] {
			u = strings.NewReplacer("/Y/", "/"+date[:4]+"/", "-D", "-"+strings.ReplaceAll(date, "-", "")).Replace(u)
			data, err := get(ctx, u)
			if err == nil {
				var plain []byte
				if plain, err = state.Uncompress(u, bytes.NewReader(data)); err == nil {
					_, err = state.ParseRegistryFile(registry, plain)
				}
			}
			if err == nil {
				return os.WriteFile(filepath.Join(dir, path.Base(u)), data, 0o644)
			}
			failed = fmt.Errorf("%s: %w", u, err)
		}
	}
	return failed
}

func get(ctx context.Context, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	return io.ReadAll(resp.Body)
}
