package database

import (
	"fmt"
	"log"
	"net/url"
	"os"
	"strconv"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

var db *gorm.DB

func initDatabase() {
	dbPath := "kitty-sites.db"
	if envPath := os.Getenv("KITTY_DB_PATH"); envPath != "" {
		dbPath = envPath
	}
	requireExisting := false
	if value := os.Getenv("KITTY_REQUIRE_DATABASE"); value != "" {
		var err error
		requireExisting, err = strconv.ParseBool(value)
		if err != nil {
			log.Fatalf("Invalid KITTY_REQUIRE_DATABASE: %v", err)
		}
	}
	var err error
	db, err = openDatabase(dbPath, requireExisting)
	if err != nil {
		log.Fatalf("failed to connect database: %v", err)
	}
}

func openDatabase(path string, requireExisting bool) (*gorm.DB, error) {
	mode := "rwc"
	if requireExisting {
		info, err := os.Stat(path)
		if err != nil {
			return nil, fmt.Errorf("required database: %w", err)
		}
		if !info.Mode().IsRegular() || info.Size() == 0 {
			return nil, fmt.Errorf("required database is not a nonempty regular file")
		}
		mode = "rw"
	}
	uri := &url.URL{Path: path}
	sqlLog := logger.New(log.Default(), logger.Config{LogLevel: logger.Error, IgnoreRecordNotFoundError: true, ParameterizedQueries: true})
	db, err := gorm.Open(sqlite.Open("file:"+uri.String()+"?mode="+mode+"&_busy_timeout=5000&_txlock=immediate"), &gorm.Config{Logger: sqlLog})
	if err != nil {
		return nil, err
	}
	if err := initialize(db, requireExisting); err != nil {
		if connection, closeErr := db.DB(); closeErr == nil {
			if closeErr := connection.Close(); closeErr != nil {
				log.Printf("Closing database after migration failure: %v", closeErr)
			}

		}
		return nil, fmt.Errorf("opening database: %w", err)
	}
	return db, nil
}

func initialize(db *gorm.DB, required bool) error {
	var version, tables int
	if err := db.Raw("PRAGMA user_version").Scan(&version).Error; err != nil {
		return err
	}
	if err := db.Raw("SELECT count(*) FROM sqlite_master WHERE type='table'").Scan(&tables).Error; err != nil {
		return err
	}
	if version == 0 && (tables != 0 || required) || version < 0 || version > 2 {
		return fmt.Errorf("not a Kitty sites database; use a fresh KITTY_DB_PATH")
	}
	models := []any{&User{}, &Site{}, &Passkey{}, &Media{}, &File{}, &Change{}}
	additions := []any{&Invitation{}, &Redemption{}, &Suspension{}}
	if version == 2 {
		models = append(models, additions...)
	}
	if version != 0 {
		for _, m := range models {
			if err := db.Session(&gorm.Session{QueryFields: true}).Limit(0).Find(m).Error; err != nil {
				return fmt.Errorf("incomplete sites database: %T: %w", m, err)
			}
		}
		if version == 2 {
			return nil
		}
		models = additions
	} else if err := db.Exec("PRAGMA journal_mode=WAL").Error; err != nil {
		return err
	} else {
		models = append(models, additions...)
	}
	return db.Transaction(func(tx *gorm.DB) error {
		if err := tx.AutoMigrate(models...); err != nil {
			return err
		}
		return tx.Exec("PRAGMA user_version=2").Error
	})
}

func GetDB() *gorm.DB {
	if db == nil {
		initDatabase()
	}
	return db
}

func CloseDB() {
	if db == nil {
		return
	}
	sqlDB, err := db.DB()
	if err != nil {
		log.Printf("Error on closing database connection: %v", err)
	} else {
		if err := sqlDB.Close(); err != nil {
			log.Printf("Error on closing database connection: %v", err)
		}
	}
	db = nil // Reset so GetDB() will reinitialize (used in tests)
}
