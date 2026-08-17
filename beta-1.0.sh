#!/usr/bin/env bash
#
# THE BLOODY BUTCHER OSINT — модульный скрипт для разведки по открытым источникам
#
# Модули (флаги комбинируются — можно указать сразу несколько за один запуск):
#   -d домен      WHOIS, DNS-записи, поддомены (crt.sh) + авто-гео по основному IP
#   -u юзернейм   Проверка по ~60 площадкам (соцсети/дев/гейминг/медиа), параллельно
#   -e email      MX-записи, Gravatar, утечки (Have I Been Pwned)
#   -p телефон    Формат, страна по коду, оператор/тип линии (numverify, опционально)
#   -i IP         WHOIS, гео/ASN (ip-api.com), обратный DNS
#   -o файл       Сохранить весь вывод в файл
#   -h            Справка
#
# В конце ВСЕГДА печатается общий сводный отчёт по всем прогнанным модулям.
#
# Зависимости: curl, dig (dnsutils/bind-utils), whois, jq
#   Debian/Ubuntu: sudo apt install curl dnsutils whois jq
#   Fedora/RHEL:   sudo dnf install curl bind-utils whois jq
#   macOS (brew):  brew install curl bind whois jq
#
# Опциональные ключи (без них скрипт работает, просто без этих проверок):
#   HIBP_API_KEY       — Have I Been Pwned, утечки email  (https://haveibeenpwned.com/API/Key)
#   NUMVERIFY_API_KEY  — оператор/тип линии телефона      (https://numverify.com)
#
# ВАЖНО: этот скрипт НЕ делает реверс-поиск "кто владелец номера/почты" по слитым
# базам и не агрегирует площадки-"пробивы". Только легальные техданные: DNS, WHOIS,
# публичные профили по нику, формат/оператор номера, гео по IP.
# Используй по доменам/аккаунтам/номерам, на проверку которых у тебя есть право.
#
set -uo pipefail

# ---------- Цвета (авто-отключение, если вывод не в терминал) ----------
if [[ -t 1 ]]; then
    RED=$'\033[0;31m'; GREEN=$'\033[0;32m'; YELLOW=$'\033[1;33m'
    BLUE=$'\033[0;34m'; CYAN=$'\033[0;36m'; BOLD=$'\033[1m'; NC=$'\033[0m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; BOLD=''; NC=''
fi

trap 'echo -e "\n${YELLOW}Прервано руками пользователя${NC}"; exit 130' INT

# ---------- Конфигурация ----------
readonly TIMEOUT=10
readonly USER_AGENT="Mozilla/5.0 (X11; Linux x86_64) bloody-butcher-osint/2.0"
readonly BATCH_SIZE=12       # параллельных запросов за раз при поиске ника
readonly BATCH_PAUSE=0.4     # пауза между пачками, сек — чтоб не долбить сайты как из пулемёта

REPORT_LINES=()

# ---------- Лог/UI хелперы ----------
log_info()    { echo -e "${BLUE}[*]${NC} $*"; }
log_success() { echo -e "${GREEN}[+]${NC} $*"; }
log_warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
log_error()   { echo -e "${RED}[-]${NC} $*" >&2; }
section()     { echo -e "\n${BOLD}${CYAN}== $* ==${NC}"; }

banner() {
    echo -e "${RED}${BOLD}"
    cat <<'EOF'
################################################
#          THE BLOODY BUTCHER — OSINT          #
#        жёстко. по фактам. без соплей.        #
################################################
EOF
    echo -e "${NC}"
}

# ---------- Утилиты ----------
lowercase() { echo -n "$1" | tr '[:upper:]' '[:lower:]'; }

md5_of() {
    if command -v md5sum >/dev/null 2>&1; then
        echo -n "$1" | md5sum | awk '{print $1}'
    elif command -v md5 >/dev/null 2>&1; then
        echo -n "$1" | md5 -q
    else
        echo ""
    fi
}

check_deps() {
    local missing=() cmd
    for cmd in curl dig whois jq; do
        command -v "$cmd" >/dev/null 2>&1 || missing+=("$cmd")
    done
    if (( ${#missing[@]} > 0 )); then
        log_warn "Не найдены утилиты: ${missing[*]}"
        log_warn "Debian/Ubuntu: sudo apt install curl dnsutils whois jq"
        echo
    fi
}

# ---------- Модуль: домен / DNS ----------
domain_recon() {
    local domain="$1"

    section "ДОМЕН: $domain"

    log_info "Копаем WHOIS..."
    if command -v whois >/dev/null 2>&1; then
        whois "$domain" 2>/dev/null \
            | grep -iE 'registrar:|creation date|expiry|updated date|name server|registrant country' \
            | sed 's/^/  /'
    else
        log_warn "whois не установлен, пропускаю"
    fi

    log_info "Тянем DNS-записи..."
    local rtype result found_any=0
    for rtype in A AAAA MX NS TXT SOA CNAME; do
        result=$(dig +short "$domain" "$rtype" 2>/dev/null)
        if [[ -n "$result" ]]; then
            found_any=1
            echo -e "  ${BOLD}${rtype}${NC}:"
            echo "$result" | sed 's/^/    /'
        fi
    done

    log_info "Ищем поддомены через Certificate Transparency (crt.sh)..."
    local subs sub_count=0
    subs=$(curl -s -L --max-time 15 "https://crt.sh/?q=%25.${domain}&output=json" \
        | jq -r '.[].name_value' 2>/dev/null \
        | sed 's/\*\.//g' | sort -u)
    if [[ -n "$subs" ]]; then
        echo "$subs" | sed 's/^/  /'
        sub_count=$(echo "$subs" | wc -l)
        log_success "Нашли уникальных поддоменов: ${sub_count}"
    else
        log_warn "Поддомены не всплыли (или crt.sh лёг)"
    fi

    REPORT_LINES+=("Домен ${domain}: DNS-записи $([[ $found_any -eq 1 ]] && echo найдены || echo пусто), поддоменов — ${sub_count}")

    local first_ip
    first_ip=$(dig +short "$domain" A 2>/dev/null | head -n1)
    if [[ -n "$first_ip" ]]; then
        log_info "Заодно пробиваем гео по основному IP (${first_ip})..."
        ip_recon "$first_ip"
    fi
}

# ---------- Модуль: юзернейм (расширенный список, параллельно) ----------
username_search() {
    local user="$1"

    section "ЮЗЕРНЕЙМ: ${user}"

    local platforms=(
        # --- Соцсети ---
        "Twitter/X|https://x.com/${user}"
        "Instagram|https://www.instagram.com/${user}/"
        "Facebook|https://www.facebook.com/${user}"
        "Threads|https://www.threads.net/@${user}"
        "Reddit|https://www.reddit.com/user/${user}"
        "Telegram|https://t.me/${user}"
        "VK|https://vk.com/${user}"
        "OK.ru|https://ok.ru/${user}"
        "TikTok|https://www.tiktok.com/@${user}"
        "YouTube|https://www.youtube.com/@${user}"
        "Pinterest|https://www.pinterest.com/${user}/"
        "Tumblr|https://${user}.tumblr.com"
        "LinkedIn|https://www.linkedin.com/in/${user}"
        "Mastodon|https://mastodon.social/@${user}"
        "Snapchat|https://www.snapchat.com/add/${user}"
        # --- Разработка ---
        "GitHub|https://github.com/${user}"
        "GitLab|https://gitlab.com/${user}"
        "Bitbucket|https://bitbucket.org/${user}"
        "DEV.to|https://dev.to/${user}"
        "Hashnode|https://hashnode.com/@${user}"
        "Replit|https://replit.com/@${user}"
        "CodePen|https://codepen.io/${user}"
        "Kaggle|https://www.kaggle.com/${user}"
        "HackerRank|https://www.hackerrank.com/${user}"
        "LeetCode|https://leetcode.com/u/${user}/"
        "SourceForge|https://sourceforge.net/u/${user}"
        "npm|https://www.npmjs.com/~${user}"
        "PyPI|https://pypi.org/user/${user}"
        "Keybase|https://keybase.io/${user}"
        "Codeforces|https://codeforces.com/profile/${user}"
        "Trello|https://trello.com/${user}"
        # --- Гейминг ---
        "Steam|https://steamcommunity.com/id/${user}"
        "Twitch|https://www.twitch.tv/${user}"
        "itch.io|https://${user}.itch.io"
        "Chess.com|https://www.chess.com/member/${user}"
        "Lichess|https://lichess.org/@/${user}"
        # --- Медиа / контент ---
        "Medium|https://medium.com/@${user}"
        "WordPress|https://${user}.wordpress.com"
        "Blogger|https://${user}.blogspot.com"
        "Quora|https://www.quora.com/profile/${user}"
        "Hacker News|https://news.ycombinator.com/user?id=${user}"
        "Product Hunt|https://www.producthunt.com/@${user}"
        "Behance|https://www.behance.net/${user}"
        "Dribbble|https://dribbble.com/${user}"
        "DeviantArt|https://www.deviantart.com/${user}"
        "Flickr|https://www.flickr.com/people/${user}"
        "500px|https://500px.com/p/${user}"
        "SoundCloud|https://soundcloud.com/${user}"
        "Spotify|https://open.spotify.com/user/${user}"
        "Last.fm|https://www.last.fm/user/${user}"
        "Goodreads|https://www.goodreads.com/${user}"
        "Letterboxd|https://letterboxd.com/${user}/"
        "MyAnimeList|https://myanimelist.net/profile/${user}"
        "AniList|https://anilist.co/user/${user}/"
        "Vimeo|https://vimeo.com/${user}"
        "Patreon|https://www.patreon.com/${user}"
        "Ko-fi|https://ko-fi.com/${user}"
        "Imgur|https://imgur.com/user/${user}"
        "9GAG|https://9gag.com/u/${user}"
        "About.me|https://about.me/${user}"
        "Linktree|https://linktr.ee/${user}"
    )

    local total=${#platforms[@]}
    local tmpdir
    tmpdir=$(mktemp -d)
    local start k entry url code

    log_info "Шерстим ${total} площадок пачками по ${BATCH_SIZE}, ждём..."

    for ((start=0; start<total; start+=BATCH_SIZE)); do
        for ((k=start; k<start+BATCH_SIZE && k<total; k++)); do
            (
                entry="${platforms[$k]}"
                url="${entry#*|}"
                code=$(curl -s -o /dev/null -w "%{http_code}" -L --max-redirs 5 \
                    -A "$USER_AGENT" --max-time "$TIMEOUT" "$url" 2>/dev/null)
                echo "$code" > "${tmpdir}/${k}"
            ) &
        done
        wait
        sleep "$BATCH_PAUSE"
    done

    local found=0 name
    for ((k=0; k<total; k++)); do
        entry="${platforms[$k]}"
        name="${entry%%|*}"
        url="${entry#*|}"
        code=$(cat "${tmpdir}/${k}" 2>/dev/null || echo "000")
        case "$code" in
            200)
                printf "${GREEN}[+]${NC} %-14s %s\n" "$name" "$url"
                found=$((found + 1))
                ;;
            404|000) ;;   # чисто — не засоряем вывод
            *)
                printf "${YELLOW}[?]${NC} %-14s код %s — глянь глазами: %s\n" "$name" "$code" "$url"
                ;;
        esac
    done
    rm -rf "$tmpdir"

    log_info "Итог: ${found} из ${total} площадок засветили ник."
    log_warn "Часть сайтов отдаёт 200 и на пустышку (soft-404) — важные находки проверяй руками."

    REPORT_LINES+=("Юзернейм ${user}: засветился на ${found} из ${total} площадок")
}

# ---------- Модуль: email ----------
email_recon() {
    local email="$1"

    section "EMAIL: $email"

    if [[ ! "$email" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$ ]]; then
        log_error "Кривой формат email"
        REPORT_LINES+=("Email ${email}: формат не прошёл, дальше не копал")
        return 1
    fi

    local domain="${email#*@}"
    log_info "Проверяем MX-записи домена ${domain}..."
    local mx
    mx=$(dig +short "$domain" MX 2>/dev/null)
    if [[ -n "$mx" ]]; then
        echo "$mx" | sed 's/^/  /'
    else
        log_warn "MX-записи не найдены"
    fi

    log_info "Ищем Gravatar..."
    local hash gcode gravatar_found="нет"
    hash=$(md5_of "$(lowercase "$email")")
    if [[ -z "$hash" ]]; then
        log_warn "Нет ни md5sum, ни md5 в системе — пропускаю Gravatar"
    else
        gcode=$(curl -s -L -o /dev/null -w "%{http_code}" --max-time "$TIMEOUT" \
            "https://www.gravatar.com/avatar/${hash}?d=404")
        if [[ "$gcode" == "200" ]]; then
            log_success "Есть Gravatar-профиль: https://www.gravatar.com/${hash}"
            gravatar_found="да"
        else
            log_info "Gravatar пустой"
        fi
    fi

    log_info "Проверяем утечки (Have I Been Pwned)..."
    local breach_count=0
    if [[ -n "${HIBP_API_KEY:-}" ]]; then
        local resp
        resp=$(curl -s -L --max-time "$TIMEOUT" \
            -H "hibp-api-key: ${HIBP_API_KEY}" -A "$USER_AGENT" \
            "https://haveibeenpwned.com/api/v3/breachedaccount/${email}")
        if [[ -n "$resp" && "$resp" != "[]" ]]; then
            log_warn "Есть утечки:"
            echo "$resp" | jq -r '.[].Name' | sed 's/^/  - /'
            breach_count=$(echo "$resp" | jq -r '. | length' 2>/dev/null || echo "?")
        else
            log_success "Утечек не найдено"
        fi
    else
        log_warn "HIBP_API_KEY не задан — пропускаю проверку утечек"
        log_info "Ключ (платно, от \$3.50/мес): https://haveibeenpwned.com/API/Key"
    fi

    REPORT_LINES+=("Email ${email}: Gravatar — ${gravatar_found}, утечек найдено — ${breach_count}")
}

# ---------- Модуль: телефон ----------
lookup_country_code() {
    # Ожидает номер вида +XXXXXXXXXX. Смотрим 3-значный код, потом 2-значный, потом 1-значный.
    local num="$1"
    local digits="${num#+}"
    local p3="${digits:0:3}" p2="${digits:0:2}" p1="${digits:0:1}"

    local codes3=(
        "212|Марокко" "213|Алжир" "216|Тунис" "218|Ливия" "220|Гамбия"
        "233|Гана" "234|Нигерия" "254|Кения" "255|Танзания" "256|Уганда"
        "260|Замбия" "263|Зимбабве" "351|Португалия" "352|Люксембург"
        "353|Ирландия" "354|Исландия" "355|Албания" "356|Мальта" "357|Кипр"
        "358|Финляндия" "359|Болгария" "370|Литва" "371|Латвия" "372|Эстония"
        "373|Молдова" "374|Армения" "375|Беларусь" "376|Андорра" "377|Монако"
        "378|Сан-Марино" "380|Украина" "381|Сербия" "382|Черногория"
        "385|Хорватия" "386|Словения" "387|Босния и Герцеговина" "389|Македония"
        "420|Чехия" "421|Словакия" "423|Лихтенштейн" "852|Гонконг" "853|Макао"
        "855|Камбоджа" "856|Лаос" "880|Бангладеш" "886|Тайвань" "960|Мальдивы"
        "961|Ливан" "962|Иордания" "963|Сирия" "964|Ирак" "965|Кувейт"
        "966|Саудовская Аравия" "967|Йемен" "968|Оман" "971|ОАЭ" "972|Израиль"
        "973|Бахрейн" "974|Катар" "975|Бутан" "976|Монголия" "977|Непал"
        "992|Таджикистан" "993|Туркменистан" "994|Азербайджан" "995|Грузия"
        "996|Киргизия" "998|Узбекистан"
    )
    local codes2=(
        "20|Египет" "27|ЮАР" "30|Греция" "31|Нидерланды" "32|Бельгия"
        "33|Франция" "34|Испания" "36|Венгрия" "39|Италия" "40|Румыния"
        "41|Швейцария" "43|Австрия" "44|Великобритания" "45|Дания" "46|Швеция"
        "47|Норвегия" "48|Польша" "49|Германия" "51|Перу" "52|Мексика"
        "54|Аргентина" "55|Бразилия" "56|Чили" "57|Колумбия" "58|Венесуэла"
        "60|Малайзия" "61|Австралия" "62|Индонезия" "63|Филиппины"
        "64|Новая Зеландия" "65|Сингапур" "66|Таиланд" "81|Япония"
        "82|Южная Корея" "84|Вьетнам" "86|Китай" "90|Турция" "91|Индия"
        "92|Пакистан" "93|Афганистан" "94|Шри-Ланка" "95|Мьянма" "98|Иран"
    )
    local codes1=( "1|США/Канада" "7|Россия/Казахстан" )

    local entry
    for entry in "${codes3[@]}"; do
        [[ "${entry%%|*}" == "$p3" ]] && { echo "${entry#*|} (+${p3})"; return 0; }
    done
    for entry in "${codes2[@]}"; do
        [[ "${entry%%|*}" == "$p2" ]] && { echo "${entry#*|} (+${p2})"; return 0; }
    done
    for entry in "${codes1[@]}"; do
        [[ "${entry%%|*}" == "$p1" ]] && { echo "${entry#*|} (+${p1})"; return 0; }
    done
    echo ""
    return 1
}

phone_recon() {
    local phone="$1"

    section "ТЕЛЕФОН: ${phone}"

    local clean
    clean=$(echo "$phone" | tr -d ' ()\-.')

    if [[ ! "$clean" =~ ^\+?[0-9]{7,15}$ ]]; then
        log_error "Кривой номер — нужны только цифры (+опционально в начале), 7-15 знаков"
        REPORT_LINES+=("Телефон ${phone}: формат не прошёл, дальше не копал")
        return 1
    fi
    [[ "$clean" == +* ]] || clean="+${clean}"
    log_success "Формат нормальный: ${clean}"

    log_info "Смотрим код страны..."
    local country
    country=$(lookup_country_code "$clean")
    if [[ -n "$country" ]]; then
        log_success "Похоже на: ${country}"
    else
        log_warn "Код страны не опознан по локальной таблице"
        country="не определена"
    fi

    log_info "Оператор / тип линии (numverify)..."
    local carrier_info="не проверялось (нет ключа)"
    if [[ -n "${NUMVERIFY_API_KEY:-}" ]]; then
        local nv_number resp valid
        nv_number="${clean#+}"
        resp=$(curl -s -L --max-time "$TIMEOUT" \
            "http://apilayer.net/api/validate?access_key=${NUMVERIFY_API_KEY}&number=${nv_number}")
        valid=$(echo "$resp" | jq -r '.valid' 2>/dev/null)
        if [[ "$valid" == "true" ]]; then
            echo "$resp" | jq -r '
              "  Страна:     \(.country_name // "—")",
              "  Оператор:   \(.carrier // "—")",
              "  Тип линии:  \(.line_type // "—")",
              "  Регион:     \(.location // "—")"
            '
            carrier_info=$(echo "$resp" | jq -r '.carrier // "неизвестен"' 2>/dev/null)
            log_success "Данные оператора получены"
        else
            log_warn "numverify не подтвердил номер (или кончился бесплатный лимит)"
        fi
    else
        log_warn "NUMVERIFY_API_KEY не задан — оператора не тянем"
        log_info "Бесплатный ключ (100 запросов/мес): https://numverify.com"
    fi

    REPORT_LINES+=("Телефон ${clean}: страна — ${country}, оператор — ${carrier_info}")
}

# ---------- Модуль: IP ----------
ip_recon() {
    local ip="$1"

    section "IP: $ip"

    if [[ ! "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ && "$ip" != *:* ]]; then
        log_warn "Не похоже на IPv4/IPv6, но всё равно пробую"
    fi

    log_info "WHOIS..."
    if command -v whois >/dev/null 2>&1; then
        whois "$ip" 2>/dev/null \
            | grep -iE 'netname|origin|country|orgname|org-name|descr|cidr' \
            | sort -u | sed 's/^/  /'
    fi

    log_info "Гео / ASN / провайдер (ip-api.com)..."
    local resp status geo_summary="нет данных"
    resp=$(curl -s -L --max-time "$TIMEOUT" \
        "http://ip-api.com/json/${ip}?fields=status,message,country,regionName,city,isp,org,as,lat,lon,reverse,query")
    status=$(echo "$resp" | jq -r '.status' 2>/dev/null)
    if [[ "$status" == "success" ]]; then
        echo "$resp" | jq -r '
          "  Страна:      \(.country)",
          "  Регион:      \(.regionName)",
          "  Город:       \(.city)",
          "  ISP:         \(.isp)",
          "  Org:         \(.org)",
          "  ASN:         \(.as)",
          "  Reverse DNS: \(.reverse)",
          "  Координаты:  \(.lat), \(.lon)"
        '
        geo_summary=$(echo "$resp" | jq -r '"\(.country), \(.city) — \(.isp)"' 2>/dev/null)
    else
        local errmsg
        errmsg=$(echo "$resp" | jq -r '.message // empty' 2>/dev/null)
        log_warn "Не удалось получить гео-данные: ${errmsg:-нет ответа от сервиса}"
    fi

    log_info "Обратный DNS..."
    local rdns
    rdns=$(dig +short -x "$ip" 2>/dev/null)
    if [[ -n "$rdns" ]]; then
        echo "$rdns" | sed 's/^/  /'
    else
        log_info "PTR-запись не найдена"
    fi

    REPORT_LINES+=("IP ${ip}: ${geo_summary}")
}

# ---------- Итоговый отчёт ----------
print_final_report() {
    echo
    echo -e "${RED}${BOLD}"
    cat <<'EOF'
################################################
#            ОБЩИЙ РАСКЛАД ПО СКАНУ            #
################################################
EOF
    echo -e "${NC}"

    if [[ ${#REPORT_LINES[@]} -eq 0 ]]; then
        log_warn "Пусто. Ни один модуль толком не отработал."
        return
    fi

    local line
    for line in "${REPORT_LINES[@]}"; do
        echo -e "  ${BOLD}▸${NC} ${line}"
    done
    echo
    log_success "Скан закончен. Пунктов в отчёте: ${#REPORT_LINES[@]}."
}

# ---------- Справка ----------
usage() {
    cat <<EOF
${BOLD}${RED}THE BLOODY BUTCHER OSINT${NC} — модульный скрипт для разведки по открытым источникам

${BOLD}Флаги комбинируются — можно закинуть сразу несколько целей за один прогон:${NC}
  $0 -d <домен>       Домен: WHOIS, DNS, поддомены, авто-гео по IP
  $0 -u <юзернейм>    Ник на ~60 площадках
  $0 -e <email>       MX, Gravatar, утечки (HIBP)
  $0 -p <телефон>     Формат, страна, оператор (numverify)
  $0 -i <IP>          WHOIS, гео/ASN, обратный DNS
  $0 -o <файл>        Сохранить весь вывод в файл
  $0 -h               Эта справка

${BOLD}Примеры:${NC}
  $0 -d example.com
  $0 -u johndoe -e johndoe@example.com -p +79991234567
  $0 -i 8.8.8.8 -o report.txt

${BOLD}Переменные окружения (опционально):${NC}
  HIBP_API_KEY        Have I Been Pwned — https://haveibeenpwned.com/API/Key
  NUMVERIFY_API_KEY   Оператор телефона — https://numverify.com

В конце всегда печатается общий отчёт по всем прогнанным модулям.
Используй по доменам/аккаунтам/номерам, на проверку которых у тебя есть право.
EOF
}

# ---------- Точка входа ----------
main() {
    local domain="" username="" email="" phone="" ip="" outfile=""
    local any_mode=0

    while getopts ":d:u:e:p:i:o:h" opt; do
        case "$opt" in
            d) domain="$OPTARG";   any_mode=1 ;;
            u) username="$OPTARG"; any_mode=1 ;;
            e) email="$OPTARG";    any_mode=1 ;;
            p) phone="$OPTARG";    any_mode=1 ;;
            i) ip="$OPTARG";       any_mode=1 ;;
            o) outfile="$OPTARG" ;;
            h) usage; exit 0 ;;
            \?) log_error "Хз что за флаг: -$OPTARG"; usage; exit 1 ;;
            :)  log_error "Флагу -$OPTARG нужен аргумент"; usage; exit 1 ;;
        esac
    done

    if [[ "$any_mode" -eq 0 ]]; then
        usage
        exit 1
    fi

    run_all() {
        banner
        check_deps
        REPORT_LINES=()

        [[ -n "$domain" ]]   && domain_recon "$domain"
        [[ -n "$username" ]] && username_search "$username"
        [[ -n "$email" ]]    && email_recon "$email"
        [[ -n "$phone" ]]    && phone_recon "$phone"
        [[ -n "$ip" ]]       && ip_recon "$ip"

        print_final_report
    }

    if [[ -n "$outfile" ]]; then
        run_all 2>&1 | tee "$outfile"
        echo
        log_info "Сохранил вывод в: $outfile (может содержать ANSI-коды цвета)"
    else
        run_all
    fi
}

main "$@"
