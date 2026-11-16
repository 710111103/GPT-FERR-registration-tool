// Package service 把 mail、register、store、sentinel 组装成可被调度层调用的一体。
//
// Python 版这里是 main.run_registration（一个 550 行的巨型函数）：
// 它同时负责取邮箱、选驱动、跑注册、设 2FA、跑 Codex、落库、触发 Flow。
// Go 版把它拆成 Orchestrator 上的几个方法，每个方法做一件事。
package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"strings"
	"time"

	"github.com/turb/gpt-register/internal/codex"
	"github.com/turb/gpt-register/internal/config"
	"github.com/turb/gpt-register/internal/domain"
	"github.com/turb/gpt-register/internal/job"
	"github.com/turb/gpt-register/internal/mail"
	"github.com/turb/gpt-register/internal/mail/genericapi"
	"github.com/turb/gpt-register/internal/register"
	"github.com/turb/gpt-register/internal/register/protocol"
	"github.com/turb/gpt-register/internal/sentinel"
	"github.com/turb/gpt-register/internal/sms"
	"github.com/turb/gpt-register/internal/store"
	_ "github.com/turb/gpt-register/internal/twofa"
)

// Orchestrator 是注册流程的总调度。
type Orchestrator struct {
	Store   *store.Store
	Mails   *mail.Registry
	Drivers *register.Registry
	Solver  sentinel.Solver
	SMS     sms.Provider
	Names   NameGenerator
	// ProxyProbe is injectable for tests. Production uses a CONNECT tunnel to
	// chatgpt.com:443, so checking a proxy does not make an application request.
	ProxyProbe func(context.Context, string) error
	// GeoLookup resolves the proxy's real egress location. Production uses the
	// cached lookup in proxy_geo.go; tests can inject a deterministic result.
	GeoLookup func(context.Context, string) (ProxyGeo, error)
}

// NameGenerator 生成显示名与生日。抽成接口便于测试固定值。
type NameGenerator interface {
	DisplayName() string
	Birthday() time.Time
}

const maxOTPEmailRounds = 2

// DefaultNames 是最简实现：从内置词表随机。
type DefaultNames struct{}

// DisplayName 返回一个符合 OpenAI 限制的英文名。
func (DefaultNames) DisplayName() string {
	first := []string{"Alex", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Jamie", "Avery"}
	last := []string{"Smith", "Johnson", "Brown", "Davis", "Miller", "Wilson", "Moore", "Clark"}
	return first[randMod(len(first))] + " " + last[randMod(len(last))]
}

// Birthday 返回 20~40 岁之间的随机生日。
func (DefaultNames) Birthday() time.Time {
	y := time.Now().Year() - 20 - randMod(20)
	m := 1 + randMod(12)
	d := 1 + randMod(28)
	return time.Date(y, time.Month(m), d, 0, 0, 0, 0, time.UTC)
}

func runRegistrationWithOTPEmailRounds(
	ctx context.Context,
	lg *job.Logger,
	email string,
	makeRequest func(round int) register.Request,
	run func(context.Context, register.Request) (register.Result, error),
) (register.Result, register.Request, error) {
	var last register.Result
	for round := 1; round <= maxOTPEmailRounds; round++ {
		req := makeRequest(round)
		res, err := run(ctx, req)
		last = res
		if err == nil || !errors.Is(err, job.ErrOTPNotReceived) || round == maxOTPEmailRounds {
			return res, req, err
		}
		if ctx.Err() != nil {
			return res, req, ctx.Err()
		}
		lg.Warnf("邮箱 %s 第 %d/%d 轮未收到验证码，继续使用同一邮箱自动重开", email, round, maxOTPEmailRounds)
	}
	return last, makeRequest(maxOTPEmailRounds), fmt.Errorf("%w: 邮箱 %s 已完成 %d 轮仍未取得验证码", job.ErrOTPNotReceived, email, maxOTPEmailRounds)
}

// Run 是 job.Runner 的实现：一次完整的注册任务。
func (o *Orchestrator) Run(ctx context.Context, j *domain.Job, lg *job.Logger) (job.Result, error) {
	cfg := config.Current()

	// 驱动选择：任务指定驱动 > 配置默认驱动
	driverMode := cfg.RegistrationDriver
	if d, ok := j.Payload["driver"].(string); ok && strings.TrimSpace(d) != "" {
		driverMode = strings.TrimSpace(d)
	}
	driver, effective, err := o.Drivers.Resolve(driverMode, cfg.RoxyHeadless, cfg.CloakHeadless)
	if err != nil {
		return job.Result{}, err
	}
	if effective != driverMode {
		lg.Infof("无头路由：%s -> %s", driverMode, effective)
	}

	// 代理选择：任务指定代理 > 健康代理池。正式注册必须使用代理，
	// 即使 NO_PROXY=true 也必须失败，绝不能静默回退到本机公网 IP。
	proxy := ""
	if p, ok := j.Payload["proxy"].(string); ok && strings.TrimSpace(p) != "" {
		proxy = config.NormalizeProxyURL(p)
		if strings.TrimSpace(proxy) == "" {
			return job.Result{}, &register.ProxyUnavailableError{
				Proxy: strings.TrimSpace(p),
				Err:   fmt.Errorf("任务指定的代理地址无效，正式注册禁止本地直连"),
			}
		}
		if err := o.checkProxy(ctx, proxy); err != nil {
			return job.Result{}, &register.ProxyUnavailableError{
				Proxy: proxy,
				Err:   fmt.Errorf("任务指定的代理预检失败: %w", err),
			}
		}
	} else {
		proxy, err = o.pickHealthyProxy(ctx, cfg, effective, proxyExclusionFingerprints(j.Payload), lg)
		if err != nil {
			return job.Result{}, err
		}
	}
	if strings.TrimSpace(proxy) == "" {
		return job.Result{}, &register.ProxyUnavailableError{
			Err: fmt.Errorf("未选择到代理，正式注册禁止本地直连"),
		}
	}

	// 断点续跑：payload 带 resume_account_id 时跳过取邮箱与建号阶段，
	// 直接用账号已确认的注册密码续跑后半程（拿 AT / session / 2FA）。
	if rid, ok := payloadInt64(j.Payload["resume_account_id"]); ok && rid > 0 {
		return o.runResume(ctx, j, cfg, driver, effective, rid, proxy, lg)
	}

	// 代理地区必须在取邮箱前确认；硬件画像要等拿到账号邮箱后再按账号种子生成。
	// 代理实际出口可能和主机名或 country 参数完全不同，因此不能在各注册步骤里临时猜测。
	proxyMetadata := map[string]any{}
	var browserIdentity *register.BrowserIdentity
	var protoDriver *protocol.Driver
	var resolvedProfile protocol.BrowserProfile
	if pd, ok := driver.(*protocol.Driver); ok {
		protoDriver = pd
		profile := pd.BrowserProfile(proxy)
		resolution := o.resolveProxyIdentity(ctx, proxy, profile)
		profile = resolution.Profile
		resolvedProfile = profile
		proxyMetadata = resolution.metadata(proxy)
		switch resolution.Status {
		case "resolved":
			geo := resolution.Geo
			lg.Infof("代理实际出口：IP=%s 国家=%s 地区=%s 城市=%s 时区=%s 来源=%s",
				geo.IP, geo.Country, geo.Region, geo.City, geo.Timezone, geo.Source)
		case "fallback":
			geoError := register.RedactedProxyErrorText(proxy, resolution.LookupError)
			lg.Warnf("代理实际出口地区查询失败，已使用%s兜底继续：语言=%s 时区=%s；原因=%s",
				proxyGeoSourceLabel(resolution.Geo.Source), profile.Language, profile.Timezone, geoError)
		case "unverified":
			_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Payload: proxyMetadata})
			geoError := register.RedactedProxyErrorText(proxy, resolution.LookupError)
			lg.Warnf("代理出口地区无法确认，已停止注册以避免浏览器画像漂移；原因=%s", geoError)
			return job.Result{}, &register.ProxyUnavailableError{
				Proxy: proxy,
				Err: fmt.Errorf(
					"代理出口地区无法确认且没有可信的 country/region 标记或 PROTOCOL_LOCALE/PROTOCOL_TIMEZONE 配置: %w",
					resolution.LookupError,
				),
			}
		case "failed":
			_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Payload: proxyMetadata})
			return job.Result{}, fmt.Errorf("代理出口地区查询被中止: %w", resolution.LookupError)
		}
		_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Payload: proxyMetadata})
	}

	lg.Infof("任务 #%d 开始：驱动=%s 邮箱来源=%s", j.ID, effective, j.EmailSource)

	// 2. 取邮箱
	box, provider, err := o.acquireMailbox(ctx, j, cfg, lg)
	if err != nil {
		return job.Result{}, err
	}
	// 立即把领取的邮箱写回数据库，让前端看板能立即看到分配的邮箱
	_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{
		Email: &box.Email,
	})
	var succeeded bool
	releaseReason := "failed"
	defer func() {
		if provider != nil {
			reason := releaseReason
			if succeeded {
				reason = "success"
			} else if ctx.Err() != nil {
				reason = "cancelled"
			}
			_ = provider.Release(context.Background(), box, reason)
		}
	}()
	lg.Infof("已领取邮箱：%s（来源 %s）", box.Email, box.Source)

	// 每个账号在注册开始前从邮箱派生独立种子，成组选择屏幕/DPR/CPU/内存/GPU。
	// 同一邮箱的两轮 OTP 重试、后续登录、刷新 AT 和查活都复用同一份画像。
	if protoDriver != nil {
		// 新账号只在这里随机一次，并立即把整套画像写入任务 payload。
		// 进程重启或同任务重试时从 payload 恢复同一个 seed，绝不重新随机；
		// Canvas/Audio 共用由主 seed 派生的账号级噪声种子。
		profile, err := loadOrCreateJobBrowserProfile(j.Payload, resolvedProfile, proxy, nil)
		if err != nil {
			return job.Result{}, err
		}
		identity := profile.RegisterIdentity()
		browserIdentity = &identity
		profile.StoreTo(proxyMetadata)
		logBrowserProfile(lg, profile)
		_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Payload: proxyMetadata})
	}

	// 3. 组织注册请求，注入 OTP 回调。
	// 同一邮箱必须完成两轮完整注册尝试；只有第二轮仍未收到验证码，才将该邮箱
	// 标记失败并交给调度层更换新邮箱。
	makeRequest := func(round int) register.Request {
		// 新一轮的开始不能继承上一轮“未收码”的释放原因。只有本轮再次失败时，
		// OTP 回调才会重新把释放原因设为 otp_timeout。
		releaseReason = "failed"
		// 邮件通常在协议提交邮箱后、OTP 回调执行前到达。取码起点必须落在
		// 本轮注册开始时；若直到回调才取 time.Now()，先到的邮件会被当成旧码过滤。
		attemptStarted := time.Now()
		if round > 1 {
			// json_patch 用 null 删除旧诊断字段，避免第二轮成功后看板仍显示
			// 第一轮取码失败的提示。失败原因本身由 releaseReason 独立控制。
			_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Payload: map[string]any{
				"otp_auto_failed_at": nil,
				"mail_auth_error":    nil,
				"mail_auth_error_at": nil,
			}})
		}
		return register.Request{
			Email:           box.Email,
			Name:            o.Names.DisplayName(),
			Birthday:        o.Names.Birthday(),
			Proxy:           proxy,
			BrowserIdentity: browserIdentity,
			OTP: func(ctx context.Context, email string) (string, error) {
				lg.Infof("等待邮箱验证码：%s", email)
				// 同步 OTPSent 阶段入库，看板即时展示
				otpSentStage := domain.Stage{Flow: "registration", OTPSent: true}
				_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{
					Email: &box.Email,
					Stage: &otpSentStage,
					Payload: map[string]any{
						"otp_email_round":      round,
						"otp_email_max_rounds": maxOTPEmailRounds,
					},
				})
				start := time.Now()
				maxWait := time.Duration(cfg.OTPMaxWaitSec) * time.Second
				poll := time.Duration(cfg.OTPPollSec) * time.Second
				if provider != nil {
					res, err := mail.WaitCodeWithRetry(ctx, provider, box, attemptStarted, maxWait, poll,
						func(elapsed, maxWait time.Duration, lastErr error) {
							if lastErr != nil {
								lg.Infof("正在等待验证码 (已等 %s/%s，取信返回: %v)...", elapsed.Round(time.Second), maxWait, lastErr)
							} else {
								lg.Infof("正在等待验证码 (已等 %s/%s，等待新邮件送达)...", elapsed.Round(time.Second), maxWait)
							}
						})
					if err == nil && strings.TrimSpace(res.Code) != "" {
						lg.Infof("已取到验证码（来源 %s，耗时 %s）", res.Source, time.Since(start).Round(time.Second))
						return res.Code, nil
					}
					// auth:error 是取码源当前返回的断路标记，可能是偶发（该 id 暂时失效），
					// 不是"这一轮还没收到码"。仍按邮箱轮次规则重开；两轮都失败后才换邮箱。
					var mailAuthErr *genericapi.AuthError
					if errors.As(err, &mailAuthErr) {
						releaseReason = "otp_timeout"
						msg := fmt.Sprintf("邮箱 %s 第 %d/%d 轮收信链路断路（取码源返回 auth:error，status=%s）", box.Email, round, maxOTPEmailRounds, mailAuthErr.Status)
						lg.Errorf("%s", msg)
						failedStage := domain.Stage{Flow: "registration", OTPSent: true}
						_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{
							Email: &box.Email,
							Stage: &failedStage,
							Payload: map[string]any{
								"mail_auth_error":    true,
								"mail_auth_error_at": time.Now().Format("2006-01-02 15:04:05"),
							},
						})
						return "", fmt.Errorf("%w: %s", job.ErrOTPNotReceived, msg)
					}
					lg.Warnf("邮箱 %s 第 %d/%d 轮自动取码失败（%v）", box.Email, round, maxOTPEmailRounds, err)
				} else {
					lg.Warnf("来源 %s 未注册自动取码 provider（第 %d/%d 轮）", box.Source, round, maxOTPEmailRounds)
				}
				releaseReason = "otp_timeout"
				_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{
					Email: &box.Email,
					Payload: map[string]any{
						"otp_auto_failed_at": time.Now().Format(time.RFC3339),
					},
				})
				return "", fmt.Errorf("%w: 邮箱 %s 第 %d/%d 轮在 %s 内未取得自动验证码", job.ErrOTPNotReceived, box.Email, round, maxOTPEmailRounds, maxWait)
			},
		}
	}

	// 4. 执行驱动。验证码未到时仅重开同一邮箱，不立即消耗邮箱池。
	started := time.Now()
	res, req, err := runRegistrationWithOTPEmailRounds(ctx, lg, box.Email, makeRequest, driver.Register)
	elapsed := time.Since(started).Round(time.Second)
	if err != nil {
		if isOTPRejected(err) {
			releaseReason = "otp_rejected"
			lg.Errorf("验证码被 OpenAI 拒绝，本邮箱停止重试且不会保存账号：%s", res.Email)
		} else if registrationCanBePersisted(res, err) {
			// 仅当验证码确已核验且账号在 OpenAI 建立成功、仅是提取会话 token 出现波动时：
			// 自动尝试使用已保存的密码与 TOTP 执行一次静默登录刷新获取 AT。
			lg.Infof("注册已在 OpenAI 完成，会话提取异常，正在尝试重新登录获取 AT: %s", res.Email)
			if protoDriver, ok := driver.(*protocol.Driver); ok {
				image := browserProfileFromAccount(res.Extra, protoDriver, proxy, res.Email)
				storeBrowserProfile(res.Extra, image)
				at, st, lerr := protoDriver.LoginWithPasswordUsingProfileLogged(ctx, res.Email, res.Password, res.TOTPSecret, extraDeviceID(res.Extra), proxy, image, nil)
				if lerr == nil && at != "" {
					res.AccessToken = at
					res.SessionToken = st
					res.Stage.CredentialAcquired = true
					err = nil
					lg.Infof("密码重新登录成功并已取得新 AT: %s", res.Email)
				} else {
					lg.Warnf("密码重新登录取 AT 失败: %v（账号与密码仍将安全入库，可随时在列表点击刷新 AT）", lerr)
				}
			}
		}
	}

	var savedAccountID int64

	// 关键保护：只有验证码确实核验通过、账号在 OpenAI 建立成功的账号，才入库保全；
	// 若验证码未收到或建号失败，绝不把空壳伪造账号写入库中！
	if registrationCanBePersisted(res, err) {
		accountStatus := "registered"
		if res.AccessToken == "" {
			accountStatus = "interrupted"
		}
		acc := domain.Account{
			Email:  res.Email,
			Status: accountStatus,
			Payload: map[string]any{
				"status":                        accountStatus,
				"access_token":                  res.AccessToken,
				"session_token":                 res.SessionToken,
				"totp_secret":                   res.TOTPSecret,
				"display_name":                  res.Name,
				"proxy_used":                    res.ProxyUsed,
				"driver":                        effective,
				"stage":                         res.Stage,
				"registered_at":                 time.Now().Format(time.RFC3339),
				"registration_password":         res.Password,
				"password":                      res.Password,
				"password_setup_login_verified": true,
			},
		}
		if res.AccessToken == "" {
			acc.Payload["token_expired"] = true
			acc.Payload["token_need_refresh"] = true
			if errors.Is(err, protocol.ErrNoSessionEstablished) {
				acc.Payload["password_setup_message"] = "注册中断：服务端未建立登录会话 (返回 {})"
			}
		} else {
			// 注册成功且拿到有效 AT：直接标活，消除 live_check_status=NULL
			acc.Payload["live_check_status"] = "live"
			acc.Payload["live_checked_at"] = time.Now().Format("2006-01-02 15:04:05")
			acc.Payload["token_expired"] = false
		}
		// 确保 device_id 100% 具备并落库
		did := res.DeviceID
		if did == "" {
			did = extraDeviceID(res.Extra)
		}
		if did == "" {
			seed := protocol.BrowserProfileFromPayload(res.Extra).Seed
			if seed == "" && browserIdentity != nil {
				seed = strings.TrimSpace(browserIdentity.Seed)
			}
			switch {
			case seed != "":
				did = sentinel.DeviceIDFromSeed(seed)
			case strings.TrimSpace(res.Email) != "":
				did = sentinel.DeviceIDFromSeed(sentinel.FingerprintSeed(res.Email))
			default:
				did = sentinel.DeviceID()
			}
		}
		acc.Payload["device_id"] = did
		for k, v := range res.Extra {
			acc.Payload[k] = v
		}
		for k, v := range proxyMetadata {
			acc.Payload[k] = v
		}
		var insErr error
		savedAccountID, insErr = o.Store.InsertAccount(ctx, acc)
		if insErr == nil {
			succeeded = true
			atStatus := "已成功获取"
			if res.AccessToken == "" {
				atStatus = "待刷新（可点击刷新AT）"
			}
			lg.Infof("账号已安全入库：#%d %s（密码: %s, AT: %s）", savedAccountID, res.Email, maskSecret(res.Password), atStatus)
			if err != nil && res.AccessToken == "" {
				// 保存部分注册结果供人工核查，但不能把缺少会话凭证的任务记作成功。
				return job.Result{
					Email:     res.Email,
					AccountID: savedAccountID,
					Stage:     res.Stage,
					Traffic:   res.Traffic,
				}, err
			}
		}
	}

	if err != nil {
		lg.Errorf("驱动 %s 失败（耗时 %s）：%v", effective, elapsed, err)
		return job.Result{Email: box.Email, Stage: res.Stage, Traffic: res.Traffic}, err
	}
	lg.Infof("驱动 %s 成功（耗时 %s）", effective, elapsed)

	// 5. 可选自动执行 Codex OAuth 授权
	if cfg.EnableCodexAuto && res.Email != "" {
		lg.Infof("[Codex] 开始自动执行 Codex 授权: %s", res.Email)
		cres, cerr := codex.RunCodexOAuth(ctx, o.Store, res.Email, proxy, o.SMS, req.OTP)
		if cerr != nil {
			lg.Warnf("[Codex] 授权失败: %v", cerr)
		} else {
			lg.Infof("[Codex] 授权状态: %s (%s)", cres.Status, cres.Message)
		}
	}

	// 6. 正常成功落库（若前面未入库）
	if !succeeded {
		acc := domain.Account{
			Email:  res.Email,
			Status: "registered",
			Payload: map[string]any{
				"status":                        "registered",
				"access_token":                  res.AccessToken,
				"session_token":                 res.SessionToken,
				"totp_secret":                   res.TOTPSecret,
				"display_name":                  res.Name,
				"proxy_used":                    res.ProxyUsed,
				"driver":                        effective,
				"stage":                         res.Stage,
				"registered_at":                 time.Now().Format(time.RFC3339),
				"registration_password":         res.Password,
				"password":                      res.Password,
				"password_setup_login_verified": true,
			},
		}
		for k, v := range res.Extra {
			acc.Payload[k] = v
		}
		for k, v := range proxyMetadata {
			acc.Payload[k] = v
		}
		var insErr error
		savedAccountID, insErr = o.Store.InsertAccount(ctx, acc)
		if insErr != nil {
			return job.Result{Email: res.Email, Stage: res.Stage, Traffic: res.Traffic},
				fmt.Errorf("保存账号失败: %w", insErr)
		}
		succeeded = true
		lg.Infof("账号已入库：#%d %s", savedAccountID, res.Email)
		return job.Result{
			Email:     res.Email,
			AccountID: savedAccountID,
			Stage:     res.Stage,
			Traffic:   res.Traffic,
		}, nil
	}

	return job.Result{
		Email:     res.Email,
		AccountID: savedAccountID,
		Stage:     res.Stage,
		Traffic:   res.Traffic,
	}, nil
}

func isOTPRejected(err error) bool {
	if err == nil {
		return false
	}
	var rejected *protocol.OTPRejectedError
	return errors.As(err, &rejected) || errors.Is(err, protocol.ErrOTPRejected)
}

// registrationCanBePersisted 是所有“密码保全/断点续跑”入口的统一闸门。
// 即使驱动层未来误把阶段标记为成功，明确的验证码拒绝也必须优先判为不可保存。
func registrationCanBePersisted(res register.Result, err error) bool {
	if isOTPRejected(err) {
		return false
	}
	return res.Password != "" && res.Stage.OTPVerified && (res.Stage.AccountCreated || res.Stage.PasswordSet)
}

// acquireMailbox 按任务覆盖与来源链领取可用邮箱。
func (o *Orchestrator) acquireMailbox(ctx context.Context, j *domain.Job, cfg *config.Config, lg *job.Logger) (domain.Mailbox, mail.Provider, error) {
	// 1. 如果任务指定了特定邮箱（例如手动单条输入或断点续跑）
	if strings.TrimSpace(j.Email) != "" {
		src := j.EmailSource
		if src == "" {
			src = cfg.EmailSource
		}
		p, _ := o.Mails.Get(src)
		return domain.Mailbox{
			Email:      strings.TrimSpace(j.Email),
			Source:     domain.EmailSource(src),
			AcquiredAt: time.Now(),
		}, p, nil
	}

	// 2. 确定候选来源列表：任务传入的来源优先
	var sources []string
	if strings.TrimSpace(j.EmailSource) != "" {
		sources = append(sources, strings.ToLower(strings.TrimSpace(j.EmailSource)))
	}
	for _, s := range cfg.EmailSources() {
		if !contains(sources, s) {
			sources = append(sources, s)
		}
	}
	// 默认兜底列表，按最常用到临时来源排序
	for _, fallback := range []string{"generic_api", "outlook", "imap", "cloudflare", "tempmailio", "mailtm"} {
		if !contains(sources, fallback) {
			sources = append(sources, fallback)
		}
	}

	// 3. 尝试从来源中领取可用邮箱
	box, provider, err := o.Mails.Acquire(ctx, sources)
	if err == nil {
		return box, provider, nil
	}

	// 4. 如果邮箱池都空了，但配置了手动 REGISTER_EMAIL
	if cfg.RegisterEmail != "" {
		return domain.Mailbox{Email: cfg.RegisterEmail, Source: "manual"}, nil, nil
	}

	return domain.Mailbox{}, nil, fmt.Errorf("未能从邮箱来源 %v 领取到可用邮箱: %w（请先在「邮箱池」导入对应素材，或确认邮箱状态为可用）", sources, err)
}

func contains(list []string, item string) bool {
	for _, s := range list {
		if strings.EqualFold(s, item) {
			return true
		}
	}
	return false
}

// pickHealthyProxy checks up to three proxies in parallel and returns the first
// proxy whose authenticated CONNECT tunnel to ChatGPT succeeds. Once returned,
// the same proxy is pinned for the complete registration flow.
func (o *Orchestrator) pickHealthyProxy(ctx context.Context, cfg *config.Config, driverMode string, excluded map[string]bool, lg *job.Logger) (string, error) {
	if cfg.NoProxy {
		return "", &register.ProxyUnavailableError{
			Err: fmt.Errorf("NO_PROXY=true 与正式注册强制代理策略冲突；请关闭 NO_PROXY 并配置 PROXY_POOL 或 PROTOCOL_PROXY"),
		}
	}
	var candidates []string
	configured := 0
	if len(cfg.ProxyPool) > 0 {
		candidates = make([]string, 0, len(cfg.ProxyPool))
		for _, raw := range cfg.ProxyPool {
			if p := config.NormalizeProxyURL(raw); p != "" {
				configured++
				if excluded[register.ProxyFingerprint(p)] {
					continue
				}
				candidates = append(candidates, p)
			}
		}
	} else {
		if cfg.ProtocolProxy != "" {
			configured = 1
			if p := config.NormalizeProxyURL(cfg.ProtocolProxy); p != "" && !excluded[register.ProxyFingerprint(p)] {
				candidates = append(candidates, p)
			}
		}
	}
	if len(candidates) == 0 {
		if configured > 0 {
			return "", fmt.Errorf("没有可更换的备用代理（已排除刚才失败的线路）")
		}
		return "", &register.ProxyUnavailableError{
			Err: fmt.Errorf("%s 注册必须使用代理，但 PROXY_POOL / PROTOCOL_PROXY 为空", driverMode),
		}
	}

	if len(candidates) > 3 {
		start := randMod(len(candidates))
		picked := make([]string, 0, 3)
		for i := 0; i < 3; i++ {
			picked = append(picked, candidates[(start+i)%len(candidates)])
		}
		candidates = picked
	}

	type probeResult struct {
		proxy string
		err   error
	}
	results := make(chan probeResult, len(candidates))
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	for _, candidate := range candidates {
		candidate := candidate
		go func() {
			results <- probeResult{proxy: candidate, err: o.checkProxy(probeCtx, candidate)}
		}()
	}
	var failures []string
	failedProxy := ""
	for range candidates {
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case result := <-results:
			if result.err == nil {
				cancel()
				lg.Infof("代理预检通过：%s", safeProxyLabel(result.proxy))
				return result.proxy, nil
			}
			if failedProxy == "" {
				failedProxy = result.proxy
			}
			failures = append(failures, safeProxyLabel(result.proxy)+": "+register.RedactedProxyErrorText(result.proxy, result.err))
		}
	}
	return "", &register.ProxyUnavailableError{
		Proxy: failedProxy,
		Err:   fmt.Errorf("未找到可用代理（已检查 %d 个）: %s", len(candidates), strings.Join(failures, "；")),
	}
}

func proxyGeoSourceLabel(source string) string {
	switch source {
	case "proxy_marker":
		return "代理声明地区"
	case "config_profile":
		return "配置画像"
	default:
		return "默认画像"
	}
}

func proxyExclusionFingerprints(payload map[string]any) map[string]bool {
	out := make(map[string]bool)
	raw, _ := payload["proxy_retry_excluded"].(string)
	for _, part := range strings.Split(raw, ",") {
		if fingerprint := strings.TrimSpace(part); fingerprint != "" {
			out[fingerprint] = true
		}
	}
	return out
}

func (o *Orchestrator) checkProxy(ctx context.Context, proxyURL string) error {
	if strings.TrimSpace(proxyURL) == "" {
		return fmt.Errorf("代理地址为空，正式注册禁止本地直连")
	}
	probe := o.ProxyProbe
	if probe == nil {
		probe = probeProxyRoute
	}
	return probe(ctx, proxyURL)
}

func safeProxyLabel(raw string) string {
	return register.RedactedProxyLabel(raw)
}

// Validate 在启动时校验配置与依赖是否自洽，提前暴露常见问题。
func Validate(cfg *config.Config, drivers *register.Registry, mails *mail.Registry) []string {
	var problems []string

	if _, ok := drivers.Lookup(cfg.RegistrationDriver); !ok {
		problems = append(problems, fmt.Sprintf(
			"REGISTRATION_DRIVER=%q 未注册，可选：%v", cfg.RegistrationDriver, drivers.Names()))
	}
	if cfg.UseEmailService {
		for _, s := range cfg.EmailSources() {
			if _, ok := mails.Get(s); !ok {
				problems = append(problems, fmt.Sprintf(
					"EMAIL_SOURCE 中的 %q 未注册，可选：%v", s, mails.Names()))
			}
		}
	}
	if len(cfg.ProxyPool) == 0 && strings.TrimSpace(cfg.ProtocolProxy) == "" {
		problems = append(problems, "未配置 PROXY_POOL 或 PROTOCOL_PROXY，正式注册将因强制代理策略而失败")
	}
	if cfg.NoProxy {
		problems = append(problems, "NO_PROXY=true 与正式注册强制代理策略冲突；未显式指定代理的注册任务会被拒绝")
	}
	if cfg.SentinelSolver == "sdk_js" {
		if err := sentinel.NewNode(cfg.NodeBin, cfg.SentinelRunnerPath).Available(); err != nil {
			problems = append(problems, fmt.Sprintf("SENTINEL_SOLVER=sdk_js 但 %v", err))
		}
	}
	return problems
}

// randomIndex 返回 [0,n) 的独立均匀随机数。
// 不能再用 time.Now().UnixNano()/1000 % n：连续两次调用落在同一微秒时
// 得到的余数完全相同，等于把「随机」退化成常量。
func randomIndex(n int) int {
	if n <= 0 {
		return 0
	}
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		return int(time.Now().UnixNano() / 1000 % int64(n))
	}
	return int(v.Int64())
}

// randMod 保留给内部批次编号等非安全用途。
func randMod(n int) int {
	if n <= 0 {
		return 0
	}
	return int(time.Now().UnixNano() / 1000 % int64(n))
}

var _ = strings.TrimSpace
var _ = slog.Info

// extraDeviceID 从驱动回传的 Extra 里取出注册时使用的 oai-did。
func extraDeviceID(extra map[string]any) string {
	if extra == nil {
		return ""
	}
	if s, ok := extra["device_id"].(string); ok {
		return s
	}
	return ""
}

// maskSecret 只露出首尾两个字符，避免明文密码进日志。
func maskSecret(s string) string {
	if len(s) <= 4 {
		return strings.Repeat("*", len(s))
	}
	return s[:2] + strings.Repeat("*", len(s)-4) + s[len(s)-2:]
}

// payloadInt64 从 payload 里安全取整数（JSON 解码后可能是 float64）。
func payloadInt64(v any) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	case string:
		if s := strings.TrimSpace(n); s != "" {
			var out int64
			if _, err := fmt.Sscanf(s, "%d", &out); err == nil {
				return out, true
			}
		}
	}
	return 0, false
}

// payloadStr 从 payload 里安全取字符串。
func payloadStr(p map[string]any, key string) string {
	if p == nil {
		return ""
	}
	if s, ok := p[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

// loadOrCreateJobBrowserProfile 恢复任务级画像；只有没有 seed 的新任务才随机一次。
// 已写入任务 payload 的 seed 和硬件字段优先，保证注册重试/进程重启后身份不漂移。
func loadOrCreateJobBrowserProfile(
	payload map[string]any,
	resolved protocol.BrowserProfile,
	proxy string,
	generateSeed func() (string, error),
) (protocol.BrowserProfile, error) {
	stored := protocol.BrowserProfileFromPayload(payload)
	if seed := strings.TrimSpace(stored.Seed); seed != "" {
		// 半残任务只补地区上下文，硬件继续由原 seed 稳定派生，不能换一套设备。
		if stored.Language == "" {
			stored.Language = resolved.Language
		}
		if stored.Timezone == "" {
			stored.Timezone = resolved.Timezone
		}
		if stored.TLSProfile == "" && stored.ChromeMajor == "" && stored.UserAgent == "" {
			stored.TLSProfile = resolved.TLSProfile
			stored.ChromeMajor = resolved.ChromeMajor
			stored.UserAgent = resolved.UserAgent
		}
		return stored.CompleteWithSeed(proxy, seed), nil
	}

	if generateSeed == nil {
		generateSeed = sentinel.RandomFingerprintSeed
	}
	seed, err := generateSeed()
	if err != nil {
		return protocol.BrowserProfile{}, err
	}
	seed = strings.TrimSpace(seed)
	if seed == "" {
		return protocol.BrowserProfile{}, fmt.Errorf("随机浏览器画像种子为空")
	}
	return resolved.Personalize(seed), nil
}

// browserProfileFromAccount 恢复账号注册时的浏览器画像。
// 旧账号缺少部分字段时，才用当前配置与代理地区补全；已有字段绝不覆盖。
// 这里只保留邮箱确定性兜底，供尚未经过启动迁移的历史账号使用。
func browserProfileFromAccount(payload map[string]any, pd *protocol.Driver, proxy, email string) protocol.BrowserProfile {
	image := protocol.BrowserProfileFromPayload(payload)
	seed := image.Seed
	if seed == "" && strings.TrimSpace(email) != "" {
		seed = sentinel.FingerprintSeed(email)
	}
	if image == (protocol.BrowserProfile{}) && pd != nil && seed != "" {
		return pd.BrowserProfileForSeed(proxy, seed)
	}
	return image.CompleteWithSeed(proxy, seed)
}

func storeBrowserProfile(payload map[string]any, image protocol.BrowserProfile) {
	image.StoreTo(payload)
}

func logBrowserProfile(lg *job.Logger, image protocol.BrowserProfile) {
	if lg == nil {
		return
	}
	lg.Infof("环境画像：TLS=%s UA=Chrome/%s 语言=%s 时区=%s 屏幕=%s DPR=%.2f CPU=%d 内存=%dGB GPU=%s",
		image.TLSProfile, image.ChromeMajor, image.Language, image.Timezone, image.Screen,
		image.DevicePixelRatio, image.HardwareConcurrency, image.DeviceMemory, image.WebGLRenderer)
}

// runResume 断点续跑：跳过取邮箱与建号阶段，用账号已确认的注册密码续跑后半程。
//
// 对应上游 core/registration_service.py 的 resume_from=password_checkpoint_saved：
// 密码已经写入 OpenAI 且本地已确认，这里只需要用密码（+ 已有 TOTP）登录拿回
// access_token / session_token，把账号补齐到可导出状态。
func (o *Orchestrator) runResume(ctx context.Context, j *domain.Job, cfg *config.Config, driver register.Driver, effective string, accountID int64, proxy string, lg *job.Logger) (job.Result, error) {
	acc, err := o.Store.GetAccount(ctx, accountID)
	if err != nil {
		return job.Result{}, fmt.Errorf("读取续跑账号失败: %w", err)
	}
	if acc == nil {
		_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Payload: map[string]any{
			"resume_error":    "断点续跑账号不存在",
			"resume_error_at": time.Now().Format("2006-01-02 15:04:05"),
		}})
		return job.Result{}, fmt.Errorf("断点续跑账号不存在: %d", accountID)
	}

	email := strings.TrimSpace(acc.Email)
	if email == "" {
		_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Payload: map[string]any{"resume_error": "账号邮箱为空"}})
		return job.Result{}, fmt.Errorf("账号 #%d 邮箱为空", accountID)
	}

	password := payloadStr(acc.Payload, "registration_password")
	if password == "" {
		password = payloadStr(acc.Payload, "password")
	}
	if password == "" {
		_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Email: &email, Payload: map[string]any{
			"resume_error": "没有已确认的注册密码",
		}})
		return job.Result{}, fmt.Errorf("账号 #%d 没有已确认的注册密码，不能断点续跑", accountID)
	}

	resumeFrom := payloadStr(j.Payload, "resume_from")
	if resumeFrom == "" {
		resumeFrom = "password_checkpoint_saved"
	}
	lg.Infof("[Job %d] 断点续跑账号 #%d（%s），阶段=%s，驱动=%s", j.ID, accountID, email, resumeFrom, effective)

	// 任务行补上邮箱与账号归属，前端看板立即对得上
	_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{
		Email:     &email,
		AccountID: &accountID,
		Payload: map[string]any{
			"resume_from":       resumeFrom,
			"resume_started_at": time.Now().Format("2006-01-02 15:04:05"),
			"resume_error":      "",
		},
	})
	_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Stage: &domain.Stage{Flow: "registration", PasswordSet: true}})

	protoDriver, ok := driver.(*protocol.Driver)
	if !ok {
		msg := "该驱动不支持断点续跑，请把驱动切到 protocol"
		_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Payload: map[string]any{"resume_error": msg}})
		return job.Result{Email: email, AccountID: accountID}, fmt.Errorf("%s", msg)
	}

	deviceID := payloadStr(acc.Payload, "device_id")
	totpSecret := payloadStr(acc.Payload, "totp_secret")
	image := browserProfileFromAccount(acc.Payload, protoDriver, proxy, email)
	storeBrowserProfile(acc.Payload, image)
	profileValues := map[string]any{}
	storeBrowserProfile(profileValues, image)
	if err := o.Store.UpdateAccountPayload(ctx, accountID, profileValues); err != nil {
		lg.Warnf("持久化账号浏览器画像失败: %v", err)
	}
	logBrowserProfile(lg, image)

	started := time.Now()
	lg.Infof("续跑步骤 1/2：使用已确认密码登录并取回会话（oai-did=%s，2FA=%t）", deviceID, totpSecret != "")
	at, st, lerr := protoDriver.LoginWithPasswordUsingProfileLogged(ctx, email, password, totpSecret, deviceID, proxy, image, func(msg string) {
		lg.Infof("%s", msg)
	})
	if lerr != nil {
		elapsed := time.Since(started).Round(time.Second)
		msg := "续跑登录失败: " + lerr.Error()
		lg.Errorf("%s（耗时 %s）", msg, elapsed)
		if acc.Payload == nil {
			acc.Payload = map[string]any{}
		}
		acc.Payload["password_setup_status"] = "verification_failed"
		acc.Payload["password_setup_message"] = "登录验收失败，查看账号密码状态"
		acc.Payload["password_setup_error"] = lerr.Error()
		acc.Payload["password_setup_at"] = time.Now().Format("2006-01-02 15:04:05")
		if strings.TrimSpace(deviceID) != "" {
			acc.Payload["device_id"] = deviceID
		}
		storeBrowserProfile(acc.Payload, image)
		acc.Status = "interrupted"
		_, _ = o.Store.InsertAccount(ctx, *acc)
		_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Payload: map[string]any{
			"resume_error":    lerr.Error(),
			"resume_error_at": time.Now().Format("2006-01-02 15:04:05"),
		}})
		return job.Result{Email: email, AccountID: accountID}, fmt.Errorf("%s", msg)
	}

	lg.Infof("续跑步骤 2/2：会话已取回，写回账号（AT 长度=%d）", len(at))
	if acc.Payload == nil {
		acc.Payload = map[string]any{}
	}
	if at != "" {
		acc.Payload["access_token"] = at
		acc.Payload["token_expired"] = false
		acc.Payload["token_need_refresh"] = false
	}
	if st != "" {
		acc.Payload["session_token"] = st
	}
	if strings.TrimSpace(deviceID) != "" {
		acc.Payload["device_id"] = deviceID
	}
	storeBrowserProfile(acc.Payload, image)
	acc.Payload["password"] = password
	acc.Payload["registration_password"] = password
	acc.Payload["password_setup_login_verified"] = true
	acc.Payload["password_setup_status"] = "success"
	acc.Payload["password_setup_message"] = "断点续跑登录验收通过"
	acc.Payload["password_setup_error"] = ""
	acc.Payload["password_setup_at"] = time.Now().Format("2006-01-02 15:04:05")
	acc.Payload["registration_password_verified"] = true
	acc.Payload["resume_completed_at"] = time.Now().Format("2006-01-02 15:04:05")
	acc.Payload["resume_from"] = resumeFrom
	acc.Payload["driver"] = effective
	if strings.TrimSpace(proxy) != "" {
		acc.Payload["proxy_used"] = proxy
	}
	acc.Status = "registered"
	acc.Archived = false

	if _, insErr := o.Store.InsertAccount(ctx, *acc); insErr != nil {
		return job.Result{Email: email, AccountID: accountID}, fmt.Errorf("续跑成功但写回账号失败: %w", insErr)
	}

	// 续跑成功后按常规路径补跑 Codex 授权
	if cfg.EnableCodexAuto {
		lg.Infof("[Codex] 开始自动执行 Codex 授权: %s", email)
		if cres, cerr := codex.RunCodexOAuth(ctx, o.Store, email, proxy, o.SMS, nil); cerr != nil {
			lg.Warnf("[Codex] 授权失败: %v", cerr)
		} else {
			lg.Infof("[Codex] 授权状态: %s (%s)", cres.Status, cres.Message)
		}
	}

	stage := domain.Stage{
		Flow:               "registration",
		AccountCreated:     true,
		PasswordSet:        true,
		OTPVerified:        true,
		CredentialAcquired: at != "",
	}
	_ = o.Store.UpdateJob(ctx, j.ID, store.JobUpdate{Stage: &stage, Payload: map[string]any{
		"resume_done": true,
	}})
	lg.Infof("断点续跑完成：%s（账号 #%d）", email, accountID)
	return job.Result{Email: email, AccountID: accountID, Stage: stage}, nil
}
