#!/usr/bin/env bash
# Внутренний адаптер движка. Вызывается только при удержании блокировки сборщика.
set -u
umask 022
Z_HOME="$(dirname "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")")"
for module in common engine service lists; do
	. "$Z_HOME/lib/$module.sh"
done

timestamps=/proc/sys/net/ipv4/tcp_timestamps

builder_pause()
{
	if has_systemd && systemctl is-active --quiet "$UNIT_NAME"; then
		systemctl stop "$UNIT_NAME" || return 1
	fi
	engine_stop
}

case "$1" in
	check)
		[ -x "$NFQWS" ] || { err "Движок nfqws2 не собран. Запустите установку приложения."; exit 1; }
		[ -n "$(fw_type)" ] || { err "Не найдены nft и iptables."; exit 1; }
		foreign="$(foreign_bypass)"
		[ -z "$foreign" ] || { err "Обнаружен другой обработчик пакетов: $foreign"; exit 1; }
		load_user_lists
		;;
	snapshot)
		name=""
		service=0
		unit_state=""
		has_systemd && unit_state="$(systemctl is-enabled "$UNIT_NAME" 2>/dev/null)"
		engine_running && name="$(state_get running_strategy)"
		has_systemd && systemctl is-active --quiet "$UNIT_NAME" && service=1
		printf '%s\n' "$(state_get current)" "$(state_get enabled)" "$name" "$service" "$unit_state" "$(cat "$timestamps" 2>/dev/null)"
		;;
	pause) builder_pause ;;
	trial) engine_start "@builder" "$2" ;;
	trial-debug)
		umask 077
		[ ! -f "$ENGINE_LOG" ] || chmod 600 "$ENGINE_LOG" || exit 1
		ZAPRET_NFQWS_EXTRA="${ZAPRET_NFQWS_EXTRA:-} --debug=1" engine_start "@builder" "$2"
		;;
	flush-dns)
		if command -v resolvectl >/dev/null; then resolvectl flush-caches >/dev/null 2>&1 || true; fi
		;;
	forget-flow)
		if command -v conntrack >/dev/null && [ -n "$5" ] && [ "$5" -gt 0 ]; then
			family=ipv4
			[[ "$3" != *:* ]] || family=ipv6
			conntrack -D -f "$family" -p "$2" -s "$3" -d "$4" --sport "$5" --dport "$6" >/dev/null 2>&1 || true
		fi
		;;
	reset)
		ip tcp_metrics delete "$2" 2>/dev/null || true
		;;
	restore)
		builder_pause || exit 1
		if [ -n "$2" ]; then state_set current "$2" || exit 1; else rm -f "$STATE_DIR/current" || exit 1; fi
		if [ -n "$3" ]; then state_set enabled "$3" || exit 1; else rm -f "$STATE_DIR/enabled" || exit 1; fi
		if has_systemd; then
			case "$6" in
				enabled) systemctl enable "$UNIT_NAME" >/dev/null 2>&1 || exit 1 ;;
				enabled-runtime) systemctl disable "$UNIT_NAME" >/dev/null 2>&1 || true
					systemctl enable --runtime "$UNIT_NAME" >/dev/null 2>&1 || exit 1 ;;
				disabled|not-found|'') [ ! -f "$UNIT_FILE" ] || systemctl disable "$UNIT_NAME" >/dev/null 2>&1 || exit 1 ;;
			esac
		fi
		if [ "$5" = 1 ]; then
			systemctl start "$UNIT_NAME" || exit 1
		elif [ -n "$4" ]; then
			engine_start "$4" || exit 1
		fi
		if [ -w "$timestamps" ] && [[ "$7" =~ ^[0-9]+$ ]]; then
			printf '%s\n' "$7" > "$timestamps" || exit 1
		fi
		;;
	apply)
		# Обычное применение стратегии без фоновой проверки обновлений из сборщика.
		update_check_background() { :; }
		service_apply "$2"
		;;
	*) exit 2 ;;
esac
