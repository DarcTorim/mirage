package agent

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"mirage/internal/singbox"
)

// UserUsage — байты пользователя за интервал.
type UserUsage struct {
	Up   uint64 `json:"up"`
	Down uint64 `json:"down"`
}

// trafficMeter опрашивает clash API sing-box раз в 3 секунды.
// У каждого соединения есть накопительные upload/download и цепочка outbound-ов;
// персональный outbound «u:<имя>» говорит, чьё это соединение.
// Байты соединения, закрывшегося между опросами, после последнего опроса теряются,
// поэтому учёт слегка занижен (обычно меньше 1–2 %).
type trafficMeter struct {
	mu    sync.Mutex
	last  map[string][2]uint64 // id соединения → последние up/down
	acc   map[string]UserUsage
	count int
}

func newTrafficMeter() *trafficMeter {
	return &trafficMeter{last: map[string][2]uint64{}, acc: map[string]UserUsage{}}
}

type clashConn struct {
	ID       string   `json:"id"`
	Upload   uint64   `json:"upload"`
	Download uint64   `json:"download"`
	Chains   []string `json:"chains"`
}

func (t *trafficMeter) run(secret func() string) {
	cl := &http.Client{Timeout: 3 * time.Second}
	for range time.Tick(3 * time.Second) {
		req, _ := http.NewRequest("GET", "http://"+singbox.ClashAPI+"/connections", nil)
		if s := secret(); s != "" {
			req.Header.Set("Authorization", "Bearer "+s)
		}
		resp, err := cl.Do(req)
		if err != nil {
			continue
		}
		var out struct {
			Connections []clashConn `json:"connections"`
		}
		err = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if err != nil {
			continue
		}
		t.observe(out.Connections)
	}
}

// observe учитывает снимок соединений (вынесено отдельно для тестов).
func (t *trafficMeter) observe(conns []clashConn) {
	t.mu.Lock()
	defer t.mu.Unlock()
	next := make(map[string][2]uint64, len(conns))
	for _, c := range conns {
		prev := t.last[c.ID]
		next[c.ID] = [2]uint64{c.Upload, c.Download}
		user := ""
		for _, ch := range c.Chains {
			if name, ok := strings.CutPrefix(ch, "u:"); ok {
				user = name
				break
			}
		}
		if user == "" {
			continue
		}
		var du, dd uint64
		if c.Upload >= prev[0] {
			du = c.Upload - prev[0]
		}
		if c.Download >= prev[1] {
			dd = c.Download - prev[1]
		}
		if du == 0 && dd == 0 {
			continue
		}
		a := t.acc[user]
		a.Up += du
		a.Down += dd
		t.acc[user] = a
	}
	t.last = next
	t.count = len(conns)
}

// take забирает накопленное (после успешной отправки панели оно обнуляется).
func (t *trafficMeter) take() map[string]UserUsage {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.acc
	t.acc = map[string]UserUsage{}
	return out
}

// giveBack возвращает данные, если панель была недоступна.
func (t *trafficMeter) giveBack(m map[string]UserUsage) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, v := range m {
		a := t.acc[k]
		a.Up += v.Up
		a.Down += v.Down
		t.acc[k] = a
	}
}

func (t *trafficMeter) open() int {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.count
}
