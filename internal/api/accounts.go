package api

import (
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"mirage/internal/keys"
	"mirage/internal/store"
)

// ---------- 2FA текущего админа ----------

func (s *Server) totpSetup(w http.ResponseWriter, r *http.Request) {
	me := sessionAdmin(r).Name
	var secret string
	err := s.st.Update(func(db *store.DB) error {
		a := db.Admin(me)
		if a == nil {
			return errNotFound
		}
		if a.TOTPEnabled {
			return errors.New("2FA уже включена")
		}
		a.TOTPSecret = keys.TOTPSecret()
		secret = a.TOTPSecret
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	var title string
	s.st.Read(func(db *store.DB) { title = db.Settings.SubTitle })
	writeJSON(w, map[string]string{"secret": secret, "uri": keys.TOTPURI(title+" panel", me, secret)})
}

func (s *Server) totpToggle(enable bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Code string }
		if err := readJSON(r, &req); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		me := sessionAdmin(r).Name
		err := s.st.Update(func(db *store.DB) error {
			a := db.Admin(me)
			if a == nil {
				return errNotFound
			}
			if !keys.TOTPVerify(a.TOTPSecret, req.Code, time.Now()) {
				return errors.New("неверный код — проверьте время на телефоне")
			}
			a.TOTPEnabled = enable
			if !enable {
				a.TOTPSecret = ""
			}
			word := "включил"
			if !enable {
				word = "отключил"
			}
			db.AddAudit("warn", actor(r), "2FA: "+word)
			return nil
		})
		if err != nil {
			writeStoreErr(w, err)
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	}
}

// ---------- администраторы ----------

type adminView struct {
	Name        string     `json:"name"`
	Role        string     `json:"role"`
	TOTPEnabled bool       `json:"totpEnabled"`
	LastLogin   *time.Time `json:"lastLogin,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
}

func (s *Server) listAdmins(w http.ResponseWriter, r *http.Request) {
	out := []adminView{}
	s.st.Read(func(db *store.DB) {
		for _, a := range db.Settings.Admins {
			out = append(out, adminView{a.Name, a.Role, a.TOTPEnabled, a.LastLogin, a.CreatedAt})
		}
	})
	writeJSON(w, out)
}

func validRole(r string) bool { return r == "admin" || r == "viewer" }

func (s *Server) createAdmin(w http.ResponseWriter, r *http.Request) {
	var req struct{ Name, Password, Role string }
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if !nameRe.MatchString(req.Name) || len(req.Password) < 10 || !validRole(req.Role) {
		writeErr(w, 400, "нужны имя, пароль от 10 символов и роль admin или viewer")
		return
	}
	err := s.st.Update(func(db *store.DB) error {
		if db.Admin(req.Name) != nil {
			return errors.New("такой админ уже есть")
		}
		db.Settings.Admins = append(db.Settings.Admins, &store.Admin{
			Name: req.Name, PassHash: keys.HashPassword(req.Password), Role: req.Role, CreatedAt: time.Now().UTC(),
		})
		db.AddAudit("warn", actor(r), "Добавлен админ «"+req.Name+"» ("+req.Role+")")
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func adminCount(db *store.DB) int {
	n := 0
	for _, a := range db.Settings.Admins {
		if a.Role == "admin" {
			n++
		}
	}
	return n
}

func (s *Server) updateAdmin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	var req struct {
		Role     string
		Password string
		Reset2FA bool `json:"reset2fa"`
	}
	if err := readJSON(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	err := s.st.Update(func(db *store.DB) error {
		a := db.Admin(name)
		if a == nil {
			return errNotFound
		}
		if req.Role != "" && req.Role != a.Role {
			if !validRole(req.Role) {
				return errors.New("роль: admin или viewer")
			}
			if a.Role == "admin" && adminCount(db) == 1 {
				return errors.New("нельзя понизить последнего админа")
			}
			a.Role = req.Role
		}
		if req.Password != "" {
			if len(req.Password) < 10 {
				return errors.New("пароль — минимум 10 символов")
			}
			a.PassHash = keys.HashPassword(req.Password)
		}
		if req.Reset2FA {
			a.TOTPEnabled, a.TOTPSecret = false, ""
		}
		db.AddAudit("warn", actor(r), "Изменён админ «"+name+"»")
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func (s *Server) deleteAdmin(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if name == sessionAdmin(r).Name {
		writeErr(w, 400, "нельзя удалить самого себя")
		return
	}
	err := s.st.Update(func(db *store.DB) error {
		i := slices.IndexFunc(db.Settings.Admins, func(a *store.Admin) bool { return a.Name == name })
		if i < 0 {
			return errNotFound
		}
		if db.Settings.Admins[i].Role == "admin" && adminCount(db) == 1 {
			return errors.New("нельзя удалить последнего админа")
		}
		db.Settings.Admins = slices.Delete(db.Settings.Admins, i, i+1)
		db.AddAudit("warn", actor(r), "Удалён админ «"+name+"»")
		return nil
	})
	if err != nil {
		writeStoreErr(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ---------- журнал аудита ----------

func (s *Server) audit(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))
	level := r.URL.Query().Get("level")
	out := []store.Event{}
	s.st.Read(func(db *store.DB) {
		for i := len(db.Events) - 1; i >= 0 && len(out) < 500; i-- {
			e := db.Events[i]
			if level != "" && e.Level != level {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(e.Message+" "+e.Actor), q) {
				continue
			}
			out = append(out, e)
		}
	})
	writeJSON(w, out)
}
