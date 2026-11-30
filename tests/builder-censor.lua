-- Packet fixtures for builder-netns.sh. The queue is confined to its disposable router.
local denied = "blocked.builder.test"
local ban_until = 0

function builder_censor(ctx, desync)
	local dis, track = desync.dis, desync.track
	local mode = desync.arg.scenario
	local segment_hit = dis.payload and dis.payload:find(denied, 1, true) ~= nil
	local flow_hit = track and track.hostname == denied
	if mode == "initial" then
		if desync.l7payload == "quic_initial" and flow_hit then return VERDICT_DROP end
		return
	end
	if not dis.tcp then return end

	local to_server = dis.tcp.th_dport == 443
	local from_server = dis.tcp.th_sport == 443
	if mode == "size" then
		if from_server and track and track.pos.server.pbcounter > 16384 then return VERDICT_DROP end
	elseif mode == "ban" then
		local now = os.time()
		if to_server and segment_hit and track and not track.lua_state.builder_ban_triggered then
			track.lua_state.builder_ban_triggered = true
			if now >= ban_until then ban_until = now + 6 end
		end
		if to_server and now < ban_until then return VERDICT_DROP end
	elseif mode == "flaky" then
		if to_server and segment_hit and track then
			local state = track.lua_state
			if state.builder_drop == nil then state.builder_drop = math.random(4) == 1 end
			if state.builder_drop then return VERDICT_DROP end
		end
	elseif to_server and ((mode == "reassembly" and flow_hit) or ((mode == "timeout" or mode == "reset") and segment_hit)) then
		if mode == "reset" then
			local response = deepcopy(dis)
			dis_reverse(response)
			response.tcp.th_flags = TH_RST + TH_ACK
			response.tcp.th_ack = (response.tcp.th_ack + #dis.payload) % 4294967296
			response.payload = ""
			rawsend_dissect_ipfrag(response, desync_opts(desync))
		end
		return VERDICT_DROP
	end
end
