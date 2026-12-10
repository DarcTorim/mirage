package store

import "time"

// Settings — глобальные настройки панели.
type Settings struct {
	PanelURL      string `json:"panelUrl"` // публичный адрес панели, например https://panel.example.com
	BasePath      string `json:"basePath"` // секретный путь панели (/x7k2.../), прячет UI от сканеров
	AdminUser     string `json:"adminUser"`
	AdminPassHash string `json:"adminPassHash"` // pbkdf2-sha256
	SessionSecret string `json:"sessionSecret"`
	SubTitle      string `json:"subTitle"` // название профиля в клиентах
	SplitRU       bool   `json:"splitRu"`  // российские сайты напрямую, мимо туннеля
	BlockAds      bool   `json:"blockAds"`
	SingBoxVer    string `json:"singBoxVersion"`

	Admins       []*Admin `json:"admins"`
	MirrorURLs   []string `json:"mirrorUrls"`   // дополнительные адреса подписки (второй домен, домен за CDN)
	RequireHTTPS bool     `json:"requireHttps"` // отклонять агентов и пробы, пришедших по HTTP
	AutoUpdate   bool     `json:"autoUpdate"`   // агенты сами обновляются до версии панели
	ACMEEmail    string   `json:"acmeEmail"`
	CFToken      string   `json:"cfToken"` // Cloudflare API token (Zone.DNS:Edit) для DNS-01
	MetricsToken string   `json:"metricsToken"`
	FeedToken    string   `json:"feedToken"` // токен публичного фида для tspu-globe
	Telegram     Telegram `json:"telegram"`
	BackupKeep   int      `json:"backupKeep"` // сколько ежедневных бэкапов хранить
}

type Telegram struct {
	BotToken    string `json:"botToken"`
	AdminChatID int64  `json:"adminChatId"`
	Alerts      bool   `json:"alerts"`  // события warn/error → админу
	UserBot     bool   `json:"userBot"` // бот отвечает пользователям: подписка, срок, трафик
	BotName     string `json:"botName"` // заполняется автоматически через getMe
}

// Admin — учётная запись панели. Роль viewer может только смотреть.
type Admin struct {
	Name        string     `json:"name"`
	PassHash    string     `json:"passHash"`
	Role        string     `json:"role"` // admin | viewer
	TOTPSecret  string     `json:"totpSecret,omitempty"`
	TOTPEnabled bool       `json:"totpEnabled"`
	LastLogin   *time.Time `json:"lastLogin,omitempty"`
	CreatedAt   time.Time  `json:"createdAt"`
}

type Reality struct {
	Enabled    bool     `json:"enabled"`
	Port       int      `json:"port"`
	SNI        string   `json:"sni"`
	SNIPool    []string `json:"sniPool"`    // запасные маски для авто-ротации
	AutoRotate bool     `json:"autoRotate"` // менять SNI, если проба фиксирует блокировку
	PrivateKey string   `json:"privateKey"`
	PublicKey  string   `json:"publicKey"`
	ShortIDs   []string `json:"shortIds"`
}

type Hysteria2 struct {
	Enabled    bool   `json:"enabled"`
	Port       int    `json:"port"`
	Obfs       bool   `json:"obfs"` // salamander: пакеты похожи на шум вместо HTTP/3
	ObfsPass   string `json:"obfsPassword"`
	Masquerade string `json:"masquerade"` // сайт, который видит зонд вместо прокси
	UpMbps     int    `json:"upMbps"`
	DownMbps   int    `json:"downMbps"`
}

type TUIC struct {
	Enabled bool `json:"enabled"`
	Port    int  `json:"port"`
}

type AnyTLS struct {
	Enabled bool   `json:"enabled"`
	Port    int    `json:"port"`
	SNI     string `json:"sni"`
}

type CDN struct {
	Enabled bool   `json:"enabled"`
	Port    int    `json:"port"`   // порт origin, куда ходит CDN (Cloudflare: 2053/2083/2087/2096/8443)
	Domain  string `json:"domain"` // домен, проксируемый через CDN (оранжевое облако)
	Path    string `json:"path"`
}

type NodeStatus struct {
	LastSeen    time.Time `json:"lastSeen"`
	Version     string    `json:"version"`
	SingBox     string    `json:"singBox"`
	SingBoxUp   bool      `json:"singBoxUp"`
	Load1       float64   `json:"load1"`
	MemUsedPct  float64   `json:"memUsedPct"`
	UptimeSec   int64     `json:"uptimeSec"`
	RxBytes     uint64    `json:"rxBytes"`
	TxBytes     uint64    `json:"txBytes"`
	RxRate      float64   `json:"rxRate"` // байт/с
	TxRate      float64   `json:"txRate"`
	Connections int       `json:"connections"`
	ConfigHash  string    `json:"configHash"`
	LastError   string    `json:"lastError"`
}

type Node struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Address     string     `json:"address"` // публичный IP или домен
	Country     string     `json:"country"` // ISO-код для флага
	Token       string     `json:"token"`   // секрет агента
	Enabled     bool       `json:"enabled"`
	CertSHA256  string     `json:"certSha256"` // отпечаток самоподписанного сертификата ноды
	ClashSecret string     `json:"clashSecret"`
	Reality     Reality    `json:"reality"`
	Hysteria2   Hysteria2  `json:"hysteria2"`
	TUIC        TUIC       `json:"tuic"`
	AnyTLS      AnyTLS     `json:"anytls"`
	CDN         CDN        `json:"cdn"`
	TLSDomain   string     `json:"tlsDomain"` // домен ноды: если задан, сертификат выпускается через ACME (DNS-01)
	Status      NodeStatus `json:"status"`
	CreatedAt   time.Time  `json:"createdAt"`
}

type User struct {
	ID        string     `json:"id"`
	Name      string     `json:"name"`
	UUID      string     `json:"uuid"`
	Password  string     `json:"password"`
	SubToken  string     `json:"subToken"`
	Enabled   bool       `json:"enabled"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	NodeIDs   []string   `json:"nodeIds"` // пусто = все ноды
	Note      string     `json:"note"`
	LastSub   *time.Time `json:"lastSub,omitempty"` // когда клиент последний раз обновлял подписку
	CreatedAt time.Time  `json:"createdAt"`

	TrafficLimit uint64     `json:"trafficLimit"` // байт, 0 — без лимита
	UsedUp       uint64     `json:"usedUp"`
	UsedDown     uint64     `json:"usedDown"`
	ResetDay     int        `json:"resetDay"` // 1..28 — ежемесячный сброс трафика, 0 — без сброса
	LastReset    *time.Time `json:"lastReset,omitempty"`
	TelegramID   int64      `json:"telegramId,omitempty"`
	LinkCode     string     `json:"linkCode,omitempty"` // код привязки Telegram (t.me/bot?start=<code>)
	NotifiedExp  bool       `json:"notifiedExp,omitempty"`
}

func (u *User) Used() uint64 { return u.UsedUp + u.UsedDown }

// OverLimit — исчерпан лимит трафика.
func (u *User) OverLimit() bool { return u.TrafficLimit > 0 && u.Used() >= u.TrafficLimit }

// Active — пользователь включён, не истёк и не исчерпал трафик.
func (u *User) Active(now time.Time) bool {
	return u.Enabled && (u.ExpiresAt == nil || now.Before(*u.ExpiresAt)) && !u.OverLimit()
}

// Allowed — пользователю доступна нода.
func (u *User) Allowed(nodeID string) bool {
	if len(u.NodeIDs) == 0 {
		return true
	}
	for _, id := range u.NodeIDs {
		if id == nodeID {
			return true
		}
	}
	return false
}

type Probe struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Location string    `json:"location"` // например «Москва, МТС»
	Token    string    `json:"token"`
	LastSeen time.Time `json:"lastSeen"`
}

type ProbeResult struct {
	ProbeID   string    `json:"probeId"`
	NodeID    string    `json:"nodeId"`
	Transport string    `json:"transport"`
	OK        bool      `json:"ok"`
	Verdict   string    `json:"verdict"` // ok | blocked | throttled | timeout | error
	LatencyMs int64     `json:"latencyMs"`
	Bytes     int64     `json:"bytes"`
	Detail    string    `json:"detail"`
	At        time.Time `json:"at"`
}

type Event struct {
	At      time.Time `json:"at"`
	Level   string    `json:"level"` // info | warn | error
	Message string    `json:"message"`
	Actor   string    `json:"actor,omitempty"` // кто сделал: admin@1.2.3.4, agent, probe, system
}

type DB struct {
	Settings Settings                `json:"settings"`
	Nodes    []*Node                 `json:"nodes"`
	Users    []*User                 `json:"users"`
	Probes   []*Probe                `json:"probes"`
	Results  map[string]*ProbeResult `json:"results"` // ключ: probe|node|transport — последний результат
	Fails    map[string]int          `json:"fails"`   // подряд идущие провалы reality по ноде
	Events   []Event                 `json:"events"`
	TGOffset int64                   `json:"tgOffset"`
	Hist     []TrafficPoint          `json:"hist"` // почасовой трафик всей сети за 7 дней
}

type TrafficPoint struct {
	At   time.Time `json:"at"`
	Up   uint64    `json:"up"`
	Down uint64    `json:"down"`
}
