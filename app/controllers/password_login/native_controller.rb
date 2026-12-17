# frozen_string_literal: true

require "securerandom"

module PasswordLogin
  # iOS App 原生用户名密码登录接口。
  #
  # App 不打开浏览器：用户输入论坛用户名 / 邮箱与密码，插件校验人机验证（discourse-captcha
  # 的 hCaptcha / reCAPTCHA）、账号密码、账号状态与 2FA，再签发一把用户 API Key。
  #
  # 刻意不使用 requires_plugin：它会让 status 也 404，App 就无法区分「没装插件」与
  # 「装了但没开」。status 始终返回 200；challenge / create 在未开启时返回 404。
  #
  # 这些接口不创建论坛登录会话，也不写 cookie（no_cookies），App 最终只保存 User-Api-Key。
  # rubocop:disable Discourse/Plugins/CallRequiresPlugin -- status 必须始终可访问
  class NativeController < ::ApplicationController
    PLUGIN_NAME = "discourse-password-login"
    VERSION = "0.1.0"
    CAPTCHA_PATH = "/password-login/captcha"

    skip_before_action :verify_authenticity_token, raise: false
    skip_before_action :check_xhr, raise: false
    skip_before_action :preload_json, raise: false
    # 这些接口本来就是给未登录的原生 App 调用的：login_required 站点也必须能取
    # status / challenge，否则 App 无法完成登录。
    skip_before_action :redirect_to_login_if_required, raise: false
    skip_before_action :block_if_requires_login, raise: false
    skip_before_action :redirect_to_profile_if_required, raise: false

    before_action :no_cookies
    before_action :no_store, only: %i[status challenge create]
    before_action :ensure_native_enabled, only: %i[challenge create]
    before_action :rate_limit_login, only: :create

    def status
      render json: {
               plugin: PLUGIN_NAME,
               version: VERSION,
               enabled: SiteSetting.password_login_enabled?,
               native: native_enabled?,
               ios: SiteSetting.password_login_ios_enabled?,
               # 与 discourse-sms / discourse-feedback 的公开配置同一套字段名，App 可以直接复用
               # 渲染验证码所需的服务商、site key 与页面路径。
               require_captcha: captcha_required?,
               captcha_available: PasswordLogin::Captcha.configured?,
               captcha_provider:
                 PasswordLogin::Captcha.configured? ? PasswordLogin::Captcha.provider : nil,
               captcha_site_key:
                 PasswordLogin::Captcha.configured? ? PasswordLogin::Captcha.site_key : nil,
               captcha_path: CAPTCHA_PATH,
             }
    end

    def challenge
      return render_error("password_login.rate_limited", 429) if challenge_rate_limited?

      nonce = SecureRandom.hex(32)
      Discourse.cache.write(nonce_cache_key(nonce), true, expires_in: 5.minutes)
      render json: { nonce: nonce, expires_in: 300 }
    end

    def create
      nonce = params[:nonce].to_s
      unless valid_nonce?(nonce) && Discourse.cache.read(nonce_cache_key(nonce))
        return render_error("password_login.nonce_mismatch", 422)
      end
      # 一次性消费：验证码或密码失败也不允许同一个 nonce 再试。
      Discourse.cache.delete(nonce_cache_key(nonce))

      if captcha_required?
        begin
          PasswordLogin::Captcha.verify!(params[:captcha_token].to_s, remote_ip: request.remote_ip)
        rescue PasswordLogin::Captcha::NotConfigured
          return render_error("password_login.captcha_not_configured", 503)
        rescue PasswordLogin::Captcha::VerificationFailed
          return render_error("password_login.captcha_failed", 422)
        rescue PasswordLogin::Captcha::Unavailable
          return render_error("password_login.captcha_unavailable", 503)
        end
      end

      login = normalized_login(params[:login])
      password = params[:password]
      # 与 SessionController#create 一样，非字符串或超长密码一律按凭据错误处理。
      if login.blank? || !password.is_a?(String) || password.empty? ||
           password.length > User.max_password_length
        return render_error("password_login.invalid_credentials", 401)
      end

      user = User.find_by_username_or_email(login)
      return render_error("password_login.invalid_credentials", 401) if user.nil?
      unless user.confirm_password?(password)
        return render_error("password_login.invalid_credentials", 401)
      end

      return render_error("password_login.password_expired", 403) if user.password_expired?(password)
      return render_error("password_login.suspended", 403) if user.respond_to?(:suspended?) && user.suspended?

      if SiteSetting.must_approve_users? && user.respond_to?(:approved?) && !user.approved? && !user.admin?
        return render_error("password_login.pending_approval", 403)
      end

      # 与 SessionController#login_error_check 保持同样的 IP / 管理员登录限制，
      # 不能让 App 接口成为这些保护的旁路。
      if ScreenedIpAddress.should_block?(request.remote_ip)
        return render_error("password_login.ip_blocked", 403)
      end
      if ScreenedIpAddress.block_admin_login?(user, request.remote_ip)
        return render_error("password_login.admin_ip_not_allowed", 403)
      end

      if second_factor_enabled?(user)
        return render_error("password_login.second_factor_required", 403)
      end

      unless user.active? && user.email_confirmed?
        return render_error("password_login.not_activated", 403)
      end

      encrypted = PasswordLogin::UserApiKeyIssuer.new(user: user, params: params).issue
      render json: { payload: encrypted }
    rescue PasswordLogin::UserApiKeyIssuer::Error => e
      Rails.logger.warn("[password-login] API key issue failed: #{e.reason}")
      render_error("password_login.#{e.reason}", 422)
    rescue StandardError => e
      Rails.logger.error("[password-login] native login failed: #{e.class}: #{e.message}")
      render_error("password_login.internal", 500)
    end

    # 验证码页必须从论坛域名加载：hCaptcha / reCAPTCHA 的 site key 只允许论坛域名，
    # 从 App 的 rawfile（file://）加载会被判「请求未获允许」。
    def captcha_page
      path = File.expand_path("../../../public/captcha.html", __dir__)
      return head :not_found unless File.file?(path)

      # 这个页面只服务验证码组件。自己设置 CSP，Rails 的 CSP 中间件看到已有
      # Content-Security-Policy 就会跳过覆盖；否则 Discourse 的 strict-dynamic
      # 策略会拦住页面里的内联初始化脚本。
      response.headers[
        "Content-Security-Policy"
      ] = "default-src 'none'; script-src 'unsafe-inline' 'unsafe-eval' https:; " \
          "style-src 'unsafe-inline' https:; img-src https: data: blob:; " \
          "frame-src https: blob: data:; connect-src https:; font-src https: data:; worker-src blob:"
      render inline: File.read(path), layout: false, content_type: "text/html"
    end

    private

    def plugin_enabled?
      SiteSetting.password_login_enabled?
    end

    def captcha_required?
      SiteSetting.password_login_require_captcha?
    end

    def captcha_configured?
      !captcha_required? || PasswordLogin::Captcha.configured?
    end

    # 原生登录可用的全部前置条件：总开关、iOS 开关、本地登录允许、验证码就绪。
    def native_enabled?
      plugin_enabled? &&
        SiteSetting.password_login_ios_enabled? &&
        local_login_allowed? &&
        captcha_configured?
    end

    def local_login_allowed?
      return false if SiteSetting.respond_to?(:enable_discourse_connect) && SiteSetting.enable_discourse_connect

      SiteSetting.enable_local_logins
    end

    def ensure_native_enabled
      render_error("password_login.disabled", 404) unless native_enabled?
    end

    # 与 SessionController#rate_limit_login 使用同一组 Redis key 与站点设置，
    # 原生登录与浏览器登录共享同一个 IP 的登录频率限制。
    def rate_limit_login
      RateLimiter.new(
        nil,
        "login-hr-#{request.remote_ip}",
        SiteSetting.max_logins_per_ip_per_hour,
        1.hour,
      ).performed!
      RateLimiter.new(
        nil,
        "login-min-#{request.remote_ip}",
        SiteSetting.max_logins_per_ip_per_minute,
        1.minute,
      ).performed!
    rescue RateLimiter::LimitExceeded
      render_error("password_login.rate_limited", 429)
    end

    def normalized_login(value)
      login = value.to_s
      return nil if login.blank?

      login = login[1..] if login[0] == "@"
      User.normalize_username(login.strip)[0..100]
    end

    def second_factor_enabled?(user)
      if user.respond_to?(:requires_second_factor_for_login?)
        user.requires_second_factor_for_login?
      elsif user.respond_to?(:has_any_second_factor_methods_enabled?)
        user.has_any_second_factor_methods_enabled? ||
          (user.respond_to?(:backup_codes_enabled?) && user.backup_codes_enabled?)
      elsif user.respond_to?(:second_factor_enabled?)
        user.second_factor_enabled?
      else
        false
      end
    end

    def valid_nonce?(nonce)
      nonce.match?(/\A[0-9a-f]{64}\z/)
    end

    def nonce_cache_key(nonce)
      "password_login:nonce:#{nonce}"
    end

    # 每个 IP 每分钟最多取 30 个 challenge。
    def challenge_rate_limited?
      bucket = Time.now.to_i / 60
      key = "password_login:challenge_rate:#{request.remote_ip}:#{bucket}"
      count = Discourse.cache.read(key).to_i + 1
      Discourse.cache.write(key, count, expires_in: 1.minute)
      count > 30
    rescue StandardError
      false
    end

    def no_store
      response.headers["Cache-Control"] = "no-store"
    end

    def render_error(code, status)
      render json: { error: code }, status: status
    end
  end
end

# rubocop:enable Discourse/Plugins/CallRequiresPlugin
