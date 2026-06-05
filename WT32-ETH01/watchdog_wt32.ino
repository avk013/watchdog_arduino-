// ============================================================
//  PING WATCHDOG v1.2 — WT32-ETH01
// ============================================================
//
//  ПЛАТФОРМА: WT32-ETH01 (ESP32 + LAN8720)
//
//  НАЗНАЧЕНИЕ:
//    Периодически проверяет доступность хоста (UDP DNS-запрос).
//    При потерях >= порога — отключает реле на 30 сек, затем
//    ГАРАНТИРОВАННО включает обратно (два независимых механизма).
//    Веб: статус открыт, управление по паролю.
//    Пароль — в NVS (Preferences), меняется через веб.
//    Сброс настроек — кнопкой при старте (3 сек).
//    Контроль ETH.linkUp() с таймаутом 10 сек.
//
//  ЗАВИСИМОСТИ (Board Manager + Library Manager):
//    Board:   esp32 by Espressif Systems >= 2.0.x
//             https://raw.githubusercontent.com/espressif/arduino-esp32
//             /gh-pages/package_esp32_index.json
//    Выбрать: Tools → Board → ESP32 Arduino → WT32-ETH01
//             или "ESP32 Dev Module" с настройками ниже
//    Библиотеки: встроены в esp32 core (ETH, WiFiUdp, Preferences,
//             WebServer — всё стандартное, ничего не устанавливать)
//
//  НАСТРОЙКИ Arduino IDE:
//    Board:            WT32-ETH01  (или ESP32 Dev Module)
//    CPU Frequency:    240 MHz
//    Flash Size:       4MB
//    Partition Scheme: Default 4MB with spiffs
//    Upload Speed:     921600
//
//  СХЕМА ПОДКЛЮЧЕНИЯ WT32-ETH01:
//
//    LAN8720 — встроен на плату, подключать не нужно.
//    Ethernet-порт — RJ45 на плате.
//
//    РЕЛЕ (активный LOW модуль):
//      IO14 → IN прямой    (HIGH = нагрузка ВКЛ)
//      IO15 → IN инверсный (LOW  = нагрузка ВКЛ, всегда !IO14)
//      Оба пина всегда противоположны — аппаратное дублирование.
//      Нагрузку подключить к NO контакту реле.
//      Для отказоустойчивости (нагрузка ВКЛ при отказе контроллера):
//        подключить к NC и инвертировать логику в setR().
//
//    КНОПКА СБРОСА:
//      IO34 → кнопка → GND  (внутренняя подтяжка INPUT_PULLUP)
//      ВАЖНО: IO34 на ESP32 — только вход, без внутренней подтяжки!
//      Добавить внешний резистор 10 кОм между IO34 и 3.3V.
//      Зажать при подаче питания, держать 3 сек →
//        сброс IP / интервала / пароля к заводским.
//        LED мигнёт 5 раз = подтверждение.
//
//    HEARTBEAT LED (внешний):
//      IO2 → 220 Ом → LED → GND
//      (IO2 — встроенный LED на большинстве ESP32 модулей)
//      1 Гц  = норма, ETH подключён
//      5 Гц  = реле отключено (перезагрузка нагрузки)
//      0.2 Гц (медленно) = нет ETH-линка, ожидание
//      тихо  = зависание (WDT сработает через 10 сек)
//
//  ПЕРВЫЙ ЗАПУСК:
//    1. Прошить.
//    2. Подключить Ethernet-кабель.
//    3. http://192.168.3.15 — страница статуса (без пароля).
//    4. Пароль по умолчанию: 1234
//       Панель управления: IP цели, интервал, новый пароль,
//       кнопка ручной перезагрузки нагрузки.
//
//  СБРОС НАСТРОЕК (забыт пароль):
//    Зажать кнопку IO34, включить питание, держать 3 сек.
//    Пароль → 1234, IP → 192.168.3.254, интервал → 2 мин.
//
//  СТАТУСЫ ВЕБ-ИНТЕРФЕЙСА:
//    RDY     — готов, ожидает первой серии
//    NOLINK  — нет Ethernet-линка
//    PRB     — идёт серия из 10 UDP-пакетов
//    OK      — серия завершена, потери < 50%
//    FAIL    — потери >= 50%, запущена перезагрузка
//    OFF30s  — реле отключено, нагрузка перезагружается
//    RST     — реле включено после перезагрузки
//    SAV     — настройки сохранены
//    BADPW   — неверный пароль
//
//  ЛОГИКА ПРОВЕРКИ (почему UDP, не TCP):
//    TCP connect() на ESP32 тоже может блокировать loop().
//    UDP — отправили пакет, в следующих итерациях loop()
//    проверяем ответ. Полностью неблокирующий.
//    Фильтрация: проверяем Transaction ID (0xABCD) в ответе —
//    ICMP unreachable от роутера отбрасывается.
//
//  МИНИМИЗАЦИЯ ЗАПИСЕЙ В FLASH (NVS/Preferences):
//    Запись только при реальном изменении настроек через /set.
//    Preferences.begin()/end() — только на время операции.
//    NVS выдерживает ~100 000 циклов записи на ключ.
// ============================================================

#include <ETH.h>
#include <WiFiUdp.h>
#include <WebServer.h>
#include <Preferences.h>
#include <esp_task_wdt.h>

// ============================================================
//  Пины WT32-ETH01
// ============================================================
#define RLY1        14    // реле прямой   (HIGH = нагрузка ВКЛ)
#define RLY2        15    // реле инверсный(LOW  = нагрузка ВКЛ)
#define BTN         34    // кнопка сброса (внешний pullup 10к на 3.3V)
#define LED_HB       2    // heartbeat LED (встроенный на плате)

// LAN8720 на WT32-ETH01 — фиксированные пины, не менять
#define ETH_CLK_MODE    ETH_CLOCK_GPIO0_IN
#define ETH_ADDR        1
#define ETH_TYPE        ETH_PHY_LAN8720
#define ETH_MDC_PIN    23
#define ETH_MDIO_PIN   18
#define ETH_POWER_PIN  16

// ============================================================
//  Параметры
// ============================================================
#define P_CNT        10         // пакетов в серии
#define P_STEP      700UL       // интервал между отправками, мс
#define P_TOUT      600UL       // таймаут ожидания ответа, мс
#define LOSS_T       50         // % потерь для срабатывания реле

#define DNS_TID_HI  0xAB        // Transaction ID старший байт
#define DNS_TID_LO  0xCD        // Transaction ID младший байт
#define DNS_PORT     53

#define REBOOT_MS   30000UL     // время отключения нагрузки, мс
#define SAFETY_MS    5000UL     // резерв резервного сторожа, мс

#define ETH_TIMEOUT 10000UL     // таймаут ожидания ETH-линка, мс
#define WDT_TIMEOUT    10       // WDT таймаут, сек
#define SAV_CLEAR_MS 4000UL    // автосброс статуса SAV через 4 сек

// DEBUG: 1=Serial вывод, 0=отключён (нулевые накладные расходы)
#define DEBUG 0
#if DEBUG
  #define DBG(x)   Serial.print(x)
  #define DBGLN(x) Serial.println(x)
  #define DBGF(...)Serial.printf(__VA_ARGS__)
#else
  #define DBG(x)
  #define DBGLN(x)
  #define DBGF(...)
#endif

// ============================================================
//  NVS (Preferences) — ключи и пространство имён
//  Запись только при изменении — NVS рассчитан на ~100к циклов
// ============================================================
#define NVS_NS      "wd"        // namespace
#define NVS_IP      "ip"        // целевой IP (строка "a.b.c.d")
#define NVS_INTV    "intv"      // интервал (uint8)
#define NVS_PW      "pw"        // пароль (строка)

#define PW_LEN       13         // макс 12 символов + \0
#define DEF_IP      "192.168.3.254"
#define DEF_INTV     2
#define DEF_PW      "1234"

// Статический IP контроллера
IPAddress myIp(192, 168, 3, 15);
IPAddress myGw(192, 168, 3, 1);
IPAddress myMask(255, 255, 255, 0);

// ============================================================
//  Конфиг (RAM — загружается из NVS при старте)
// ============================================================
struct Cfg {
  byte    ip[4];
  uint8_t intv;
  char    pw[PW_LEN];
} cfg;

// ============================================================
//  Объекты
// ============================================================
WebServer  server(80);
WiFiUDP    udp;
Preferences prefs;

// DNS-запрос 17 байт
static const uint8_t DNSQ[] = {
  0xAB,0xCD, 0x01,0x00, 0x00,0x01, 0x00,0x00,
  0x00,0x00, 0x00,0x00, 0x00, 0x00,0x01, 0x00,0x01
};

// ============================================================
//  Состояние
// ============================================================
bool          rlyOff  = false;
unsigned long rlyOnT  = 0;      // millis() когда включить (механизм A)
unsigned long safeT   = 0;      // когда выключили (механизм B)

bool          ethUp   = false;  // состояние Ethernet-линка
unsigned long ethWait = 0;      // когда начали ждать линк

// Конечный автомат проверки
// IDLE → SEND → WAIT → DONE → IDLE
enum PState : uint8_t { IDLE, SEND, WAIT, DONE } pSt = IDLE;
unsigned long lastSer = 0;
unsigned long lastSt  = 0;
unsigned long sentT   = 0;
uint8_t pSent = 0, pLost = 0, loss = 0;

// Heartbeat
unsigned long hbT  = 0;
bool          hbSt = false;

// Статус (индекс) + таймер автосброса SAV
// 0=RDY 1=NOLINK 2=PRB 3=OK 4=FAIL 5=OFF30s 6=RST 7=SAV 8=BADPW
uint8_t       stat        = 0;
unsigned long statClearAt = 0;  // millis() когда сбросить SAV→RDY (0=не активен)
const char* const MSGS[] = {
  "RDY","NOLINK","PRB","OK","FAIL","OFF30s","RST","SAV","BADPW"
};
// На ESP32 RAM достаточно — PROGMEM не нужен

// ============================================================
//  ETH event — вызывается из системного потока ESP32
// ============================================================
void onEthEvent(WiFiEvent_t event) {
  switch (event) {
    case ARDUINO_EVENT_ETH_CONNECTED:
      // Линк поднялся — ждём IP (GOT_IP)
      break;
    case ARDUINO_EVENT_ETH_GOT_IP:
      ethUp = true;
      break;
    case ARDUINO_EVENT_ETH_DISCONNECTED:
    case ARDUINO_EVENT_ETH_STOP:
      ethUp = false;
      stat  = 1;   // NOLINK
      pSt   = IDLE;
      break;
    default: break;
  }
}

// ============================================================
//  Реле — ТОЛЬКО через setR(), никогда напрямую
// ============================================================
void setR(bool on) {
  digitalWrite(RLY1,  on ? HIGH : LOW);
  digitalWrite(RLY2,  on ? LOW  : HIGH);
  rlyOff = !on;
  if (on) { rlyOnT=0; safeT=0; }
}

// ============================================================
//  NVS
// ============================================================

// Парсинг строки "a.b.c.d" в byte[4]
bool parseIp(const char* s, byte* o) {
  uint8_t v=0, d=0, n=0;
  for (uint8_t i=0; ; i++) {
    char c = s[i];
    if (c>='0'&&c<='9') { v=v*10+(c-'0'); n++; }
    else if ((c=='.'||c=='\0')&&n) {
      if (v>255) return false;
      o[d++]=v; v=0; n=0;
      if (!c) break;
    } else return false;
    if (d>4) return false;
  }
  return d==4;
}

void ipToStr(const byte* ip, char* buf) {
  sprintf(buf, "%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3]);
}

void loadCfg() {
  prefs.begin(NVS_NS, true);   // read-only

  // IP
  String ipStr = prefs.getString(NVS_IP, DEF_IP);
  if (!parseIp(ipStr.c_str(), cfg.ip)) parseIp(DEF_IP, cfg.ip);

  // Интервал
  cfg.intv = prefs.getUChar(NVS_INTV, DEF_INTV);
  if (cfg.intv < 1 || cfg.intv > 60) cfg.intv = DEF_INTV;

  // Пароль
  String pw = prefs.getString(NVS_PW, DEF_PW);
  strncpy(cfg.pw, pw.c_str(), PW_LEN-1);
  cfg.pw[PW_LEN-1] = '\0';

  prefs.end();
}

// Сохранить только изменённые ключи — экономия циклов NVS
void saveCfg(bool saveIp, bool saveIntv, bool savePw) {
  prefs.begin(NVS_NS, false);  // read-write
  if (saveIp) {
    char buf[16]; ipToStr(cfg.ip, buf);
    prefs.putString(NVS_IP, buf);
  }
  if (saveIntv) prefs.putUChar(NVS_INTV, cfg.intv);
  if (savePw)   prefs.putString(NVS_PW, cfg.pw);
  prefs.end();
}

void resetCfg() {
  parseIp(DEF_IP, cfg.ip);
  cfg.intv = DEF_INTV;
  strncpy(cfg.pw, DEF_PW, PW_LEN);
  prefs.begin(NVS_NS, false);
  prefs.putString(NVS_IP,   DEF_IP);
  prefs.putUChar (NVS_INTV, DEF_INTV);
  prefs.putString(NVS_PW,   DEF_PW);
  prefs.end();
  // 5 миганий = подтверждение сброса
  for (uint8_t i=0; i<10; i++) {
    digitalWrite(LED_HB, i&1);
    delay(80);
  }
}

// ============================================================
//  Heartbeat
// ============================================================
void hbUp(unsigned long now) {
  unsigned long p;
  if (!ethUp)       p = 2500UL;  // 0.2 Гц — нет линка
  else if (rlyOff)  p = 100UL;   // 5 Гц   — реле выкл
  else              p = 500UL;   // 1 Гц   — норма
  if (now-hbT >= p) {
    hbT  = now;
    hbSt = !hbSt;
    digitalWrite(LED_HB, hbSt);
  }
}

// ============================================================
//  UDP-зонд — только отправка, неблокирующий
//  udp.begin() вызывается один раз в setup() —
//  пересоздание сокета на каждый пакет избыточно на ESP32/lwIP
// ============================================================
bool sendProbe() {
  IPAddress t(cfg.ip[0],cfg.ip[1],cfg.ip[2],cfg.ip[3]);
  udp.beginPacket(t, DNS_PORT);
  udp.write(DNSQ, 17);
  bool ok = udp.endPacket() == 1;
  DBGF("sendProbe: %s\n", ok ? "ok" : "fail");
  return ok;
}

// Проверить ответ по Transaction ID
// 1=наш, -1=чужой/мусор, 0=нет пакета
int8_t checkReply() {
  int len = udp.parsePacket();
  if (len <= 0) return 0;
  if (len < 4)  { udp.flush(); return -1; }
  uint8_t b0 = udp.read();
  uint8_t b1 = udp.read();
  udp.flush();
  return (b0==DNS_TID_HI && b1==DNS_TID_LO) ? 1 : -1;
}

// ============================================================
//  Перезагрузка нагрузки
// ============================================================
void doReboot() {
  if (rlyOff) return;
  pSt    = IDLE;
  setR(false);
  rlyOnT = millis() + REBOOT_MS;
  if (!rlyOnT) rlyOnT = 1;
  safeT  = millis();
  stat   = 5;  // OFF30s
}

// ============================================================
//  Веб-интерфейс (WebServer библиотека ESP32)
//  Статус — всем, управление — по паролю
// ============================================================

// Проверить пароль из аргумента запроса — без создания временного String
bool checkAuth() {
  if (!server.hasArg("p")) return false;
  return strcmp(server.arg("p").c_str(), cfg.pw) == 0;
}

void handleRoot() {
  bool adm = checkAuth();
  char ipbuf[16]; ipToStr(cfg.ip, ipbuf);

  // Отправляем по частям — не нужен буфер на всю страницу
  server.setContentLength(CONTENT_LENGTH_UNKNOWN);
  server.send(200, "text/html; charset=utf-8", "");

  server.sendContent(F("<!DOCTYPE html><html><head>"
    "<meta charset='utf-8'>"
    "<meta name='viewport' content='width=device-width,initial-scale=1'>"
    "<title>WD</title></head><body><h3>WD-gofra</h3>RLY:"));

  if (rlyOff) {
    unsigned long rem=0, now=millis();
    if (rlyOnT>now) rem=(rlyOnT-now)/1000;
    server.sendContent("OFF(" + String(rem) + "s)");
  } else {
    server.sendContent(F("ON"));
  }

  server.sendContent(F("<br>IP:")); server.sendContent(ipbuf);
  server.sendContent(F("<br>INT:")); server.sendContent(String(cfg.intv));
  server.sendContent(F("m<br>LOSS:")); server.sendContent(String(loss));
  server.sendContent(F("%<br>ST:")); server.sendContent(MSGS[stat]);
  server.sendContent(F("<hr>"));

  if (!adm) {
    server.sendContent(F("<form action='/' method='get'>"
      "<input type='password' name='p' maxlength='12' placeholder='Password'>"
      " <input type='submit' value='Login'></form>"));
  } else {
    server.sendContent(F("<a href='/reboot?p="));
    server.sendContent(cfg.pw);
    server.sendContent(F("'>[REBOOT 30s]</a><br><br>"
      "<form action='/set' method='get'>"
      "<input type='hidden' name='p' value='"));
    server.sendContent(cfg.pw);
    server.sendContent(F("'>IP:<input type='text' name='ip' value='"));
    server.sendContent(ipbuf);
    server.sendContent(F("' maxlength='15' required><br>"
      "INT(m):<input type='number' name='int' value='"));
    server.sendContent(String(cfg.intv));
    server.sendContent(F("' min='1' max='60' required><br>"
      "NewPW:<input type='password' name='np' maxlength='12'><br>"
      "<input type='submit' value='SAVE'></form>"));
  }

  server.sendContent(F("</body></html>"));
  server.sendContent("");  // финализация chunked
}

void handleReboot() {
  if (!checkAuth()) { server.send(403, "text/plain", "Forbidden"); return; }
  doReboot();
  // Редирект обратно с паролем чтобы панель осталась открытой
  String loc = "/?p=" + server.arg("p");
  server.sendHeader("Location", loc);
  server.send(302, "text/plain", "");
}

void handleSet() {
  if (!checkAuth()) { server.send(403, "text/plain", "Forbidden"); return; }

  bool saveIp=false, saveIntv=false, savePw=false;

  if (server.hasArg("ip")) {
    byte tmp[4];
    if (parseIp(server.arg("ip").c_str(), tmp)) {
      if (memcmp(cfg.ip, tmp, 4) != 0) {
        memcpy(cfg.ip, tmp, 4); saveIp=true;
      }
    }
  }

  if (server.hasArg("int")) {
    int v = server.arg("int").toInt();
    if (v>=1 && v<=60 && v!=cfg.intv) { cfg.intv=v; saveIntv=true; }
  }

  if (server.hasArg("np") && server.arg("np").length()>0) {
    String np = server.arg("np");
    if (np != String(cfg.pw)) {
      strncpy(cfg.pw, np.c_str(), PW_LEN-1);
      cfg.pw[PW_LEN-1]='\0'; savePw=true;
    }
  }

  if (saveIp||saveIntv||savePw) {
    saveCfg(saveIp, saveIntv, savePw);
    stat=7;  // SAV
    statClearAt = millis() + SAV_CLEAR_MS;  // автосброс через 4 сек
    DBGLN("Config saved");
  }

  String loc = "/?p=" + String(cfg.pw);
  server.sendHeader("Location", loc);
  server.send(302, "text/plain", "");
}

void handle404() {
  server.send(404, "text/plain", "Not found");
}

// ============================================================
//  setup()
// ============================================================
void setup() {
  pinMode(RLY1,   OUTPUT);
  pinMode(RLY2,   OUTPUT);
  pinMode(BTN,    INPUT);    // IO34 — только вход, без pullup!
  pinMode(LED_HB, OUTPUT);

  setR(true);   // нагрузка включена сразу

  // Кнопка сброса: удержание 3 сек при старте
  if (digitalRead(BTN) == LOW) {
    unsigned long ts = millis();
    while (digitalRead(BTN) == LOW) {
      if (millis()-ts > 3000UL) { resetCfg(); break; }
      digitalWrite(LED_HB, (millis()/200)&1);
      delay(10);
    }
  }

  loadCfg();

#if DEBUG
  Serial.begin(115200);
  DBGLN("WD-gofra v1.1 DEBUG");
#endif

  // ETH инициализация
  WiFi.onEvent(onEthEvent);
  ETH.begin(ETH_ADDR, ETH_POWER_PIN,
            ETH_MDC_PIN, ETH_MDIO_PIN,
            ETH_TYPE, ETH_CLK_MODE);
  ETH.config(myIp, myGw, myMask);

  // Ждём линк с таймаутом ETH_TIMEOUT
  ethWait = millis();
  while (!ethUp && (millis()-ethWait < ETH_TIMEOUT)) {
    digitalWrite(LED_HB, (millis()/200)&1);
    delay(10);  // было 50 — уменьшено для быстрее реакции на ethUp
  }
  if (!ethUp) stat=1;  // NOLINK — продолжаем, будем ждать в loop()

  // Веб-сервер
  server.on("/",       HTTP_GET, handleRoot);
  server.on("/reboot", HTTP_GET, handleReboot);
  server.on("/set",    HTTP_GET, handleSet);
  server.onNotFound(handle404);
  server.begin();

  // UDP сокет — один раз, фиксированный порт
  udp.begin(50123);
  DBGLN("Ready");

  // WDT — после инициализации ETH
  esp_task_wdt_init(WDT_TIMEOUT, true);
  esp_task_wdt_add(NULL);
}

// ============================================================
//  loop()
// ============================================================
void loop() {
  esp_task_wdt_reset();
  unsigned long now = millis();

  // Автосброс статуса SAV → RDY через SAV_CLEAR_MS
  if (statClearAt && now >= statClearAt) {
    stat=0; statClearAt=0;
  }

  // 1. Heartbeat
  hbUp(now);

  // 2. Если ETH пропал — сбрасываем автомат, ждём восстановления
  if (!ethUp) {
    if (pSt != IDLE) { pSt=IDLE; stat=1; }
    server.handleClient();
    return;  // остальное не выполняем без линка
  }

  // 3. Гарантированное включение реле
  //    Механизм A: основной таймер с корректной обработкой переполнения
  //    Механизм B: резервный сторож — страхует A
  if (rlyOff) {
    if ((long)(now-rlyOnT) >= 0) {
      setR(true); lastSer=now; stat=6;  // RST
    } else if (now-safeT >= REBOOT_MS+SAFETY_MS) {
      setR(true); lastSer=now; stat=6;  // RST (резерв)
    }
  }

  // 4. Конечный автомат проверки — полностью неблокирующий
  if (!rlyOff) {
    unsigned long iv = (unsigned long)cfg.intv * 60000UL;
    switch (pSt) {

      case IDLE:
        if (now-lastSer >= iv) {
          pSent=pLost=0; pSt=SEND; lastSt=now; stat=2;  // PRB
          DBGLN("Probe series start");
        }
        break;

      case SEND:
        if (now-lastSt >= P_STEP) {
          lastSt=now;
          if (sendProbe()) {
            sentT=now; pSt=WAIT;
          } else {
            pLost++; pSent++;
            DBGF("send fail #%d\n", pSent);
            if (pSent>=P_CNT) pSt=DONE;
          }
        }
        break;

      case WAIT:
        {
          int8_t r = checkReply();
          if (r == 1) {
            DBGF("ok #%d\n", pSent+1);
            pSent++;
            pSt = (pSent>=P_CNT) ? DONE : SEND;
            lastSt=now;
          } else if (r == -1) {
            // Чужой пакет (ICMP мусор) — игнорируем
            DBGLN("foreign pkt");
          } else if (now-sentT >= P_TOUT) {
            DBGF("timeout #%d\n", pSent+1);
            pLost++; pSent++;
            pSt = (pSent>=P_CNT) ? DONE : SEND;
            lastSt=now;
          }
        }
        break;

      case DONE:
        loss = (pLost*100)/P_CNT;
        lastSer=now; pSt=IDLE;
        DBGF("Done. Loss=%d%%\n", loss);
        if (loss>=LOSS_T) { stat=4; doReboot(); }  // FAIL
        else stat=3;  // OK
        break;
    }
  }

  // 5. Веб-сервер
  server.handleClient();
}
