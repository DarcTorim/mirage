package agent

import "testing"

func TestTrafficMeter(t *testing.T) {
	m := newTrafficMeter()
	m.observe([]clashConn{
		{ID: "1", Upload: 100, Download: 1000, Chains: []string{"u:ivan"}},
		{ID: "2", Upload: 5, Download: 50, Chains: []string{"direct"}}, // не пользовательский
	})
	m.observe([]clashConn{
		{ID: "1", Upload: 150, Download: 3000, Chains: []string{"u:ivan"}},
		{ID: "3", Upload: 10, Download: 20, Chains: []string{"u:мама"}},
	})
	got := m.take()
	if got["ivan"] != (UserUsage{Up: 150, Down: 3000}) {
		t.Fatalf("ivan: %+v", got["ivan"])
	}
	if got["мама"] != (UserUsage{Up: 10, Down: 20}) {
		t.Fatalf("мама: %+v", got["мама"])
	}
	if len(m.take()) != 0 {
		t.Fatal("take должен обнулять накопленное")
	}
	m.giveBack(got)
	if m.take()["ivan"].Down != 3000 {
		t.Fatal("giveBack потерял данные")
	}
	// счётчик соединения не может уменьшиться; если уменьшился — это новое соединение с тем же id
	m.observe([]clashConn{{ID: "1", Upload: 10, Download: 10, Chains: []string{"u:ivan"}}})
	if m.open() != 1 {
		t.Fatal("число соединений")
	}
}
