package runtime

func ssAuthenticatedUserID(value any, fallback int) int {
	if user, ok := value.(interface{ UserID() int }); ok {
		return user.UserID()
	}
	return fallback
}

func (d *SSDriver) addSSOnlineIP(rt *ssPortRuntime, userID int, ip string) {
	if ip == "" {
		return
	}
	rt.onlineMu.Lock()
	defer rt.onlineMu.Unlock()
	if rt.cfg.IsMultiUser {
		if rt.userOnlineIP[userID] == nil {
			rt.userOnlineIP[userID] = make(map[string]struct{})
		}
		rt.userOnlineIP[userID][ip] = struct{}{}
		return
	}
	rt.onlineIP[ip] = struct{}{}
}

func (d *SSDriver) addSSTraffic(rt *ssPortRuntime, userID int, upload, download int64) {
	if rt.cfg.IsMultiUser {
		rt.trafficMu.Lock()
		current := rt.userTraffic[userID]
		current.Upload += upload
		current.Download += download
		rt.userTraffic[userID] = current
		rt.trafficMu.Unlock()
		return
	}
	rt.upload.Add(upload)
	rt.download.Add(download)
}
