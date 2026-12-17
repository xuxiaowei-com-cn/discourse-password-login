# frozen_string_literal: true

require "net/http"
require "uri"
require "json"
require "openssl"
require "timeout"

module PasswordLogin
  # 验证官方 discourse-captcha 插件配置的人机验证 token。
  #
  # discourse-captcha 把 token 暂存在浏览器会话（server_session）里再由它自己的服务校验；
  # 原生 App 没有浏览器会话，所以这里直接拿同一组 site settings（服务商 / site key / secret）
  # 调服务商接口校验，不绕过验证，也不新开一套验证码配置。
  class Captcha
    class Error < StandardError
    end
    class NotConfigured < Error
    end
    class VerificationFailed < Error
    end
    class Unavailable < Error
    end

    HCAPTCHA = "hcaptcha"
    RECAPTCHA_V2 = "recaptcha_v2"
    RECAPTCHA_V3 = "recaptcha_v3"
    PROVIDERS = [HCAPTCHA, RECAPTCHA_V2, RECAPTCHA_V3].freeze
    # 与 App 里新加的验证码页一致；reCAPTCHA v3 的服务端校验必须核对 action。
    RECAPTCHA_ACTION = "login"
    HCAPTCHA_VERIFY_URL = "https://hcaptcha.com/siteverify"
    RECAPTCHA_VERIFY_URL = "https://www.google.com/recaptcha/api/siteverify"
    TIMEOUT_SECONDS = 5

    class << self
      # 官方 discourse-captcha 插件是否启用，并且配置了受支持的服务商。
      def enabled?
        SiteSetting.respond_to?(:discourse_captcha_enabled) &&
          SiteSetting.discourse_captcha_enabled &&
          provider.in?(PROVIDERS)
      end

      # 是否启用且 site key / secret 都配置完整。
      def configured?
        return false unless enabled?

        secret, _url, key = configuration
        secret.present? && key.present?
      rescue NotConfigured
        false
      end

      def provider
        return nil unless SiteSetting.respond_to?(:discourse_captcha_provider)

        SiteSetting.discourse_captcha_provider.to_s
      end

      # 公开的 site key（只用于客户端渲染验证码，不含 secret）。
      def site_key
        return nil unless configured?

        _secret, _url, key = configuration
        key.presence
      rescue NotConfigured
        nil
      end

      # 校验 App 提交的 token；token 为空或验证不通过都按 VerificationFailed 处理。
      # 返回值与 SMS / Feedback 插件一致：成功返回 true，失败抛分类异常。
      def verify!(token, remote_ip: nil)
        raise NotConfigured unless configured?
        raise VerificationFailed if token.blank?

        secret, url, = configuration
        response = post_verification(url, secret, token, remote_ip)
        raise Unavailable unless response.is_a?(Net::HTTPSuccess)

        json = parse_json(response.body)
        raise Unavailable if json.nil?
        raise VerificationFailed if json["success"] != true

        verify_recaptcha_v3!(json) if provider == RECAPTCHA_V3

        true
      end

      private

      def configuration
        case provider
        when HCAPTCHA
          [SiteSetting.hcaptcha_secret_key, HCAPTCHA_VERIFY_URL, SiteSetting.hcaptcha_site_key]
        when RECAPTCHA_V2
          [
            SiteSetting.recaptcha_v2_secret_key,
            RECAPTCHA_VERIFY_URL,
            SiteSetting.recaptcha_v2_site_key,
          ]
        when RECAPTCHA_V3
          [
            SiteSetting.recaptcha_v3_secret_key,
            RECAPTCHA_VERIFY_URL,
            SiteSetting.recaptcha_v3_site_key,
          ]
        else
          raise NotConfigured
        end
      end

      def verify_recaptcha_v3!(json)
        raise VerificationFailed if json["action"] != RECAPTCHA_ACTION

        threshold =
          if SiteSetting.respond_to?(:recaptcha_v3_score_threshold)
            SiteSetting.recaptcha_v3_score_threshold.to_f
          else
            0.5
          end

        score = json["score"]
        raise VerificationFailed if !score.is_a?(Numeric) || score < threshold
      end

      def post_verification(url, secret, token, remote_ip)
        uri = URI.parse(url)
        params = { "secret" => secret.to_s, "response" => token.to_s }
        params["remoteip"] = remote_ip.to_s if remote_ip.present?

        FinalDestination::HTTP.start(
          uri.hostname,
          uri.port,
          use_ssl: uri.scheme == "https",
          open_timeout: TIMEOUT_SECONDS,
          read_timeout: TIMEOUT_SECONDS,
          write_timeout: TIMEOUT_SECONDS,
        ) do |http|
          request = FinalDestination::HTTP::Post.new(uri.request_uri)
          request.set_form_data(params)
          http.request(request)
        end
      rescue Timeout::Error,
             SocketError,
             SystemCallError,
             OpenSSL::SSL::SSLError,
             Net::ProtocolError,
             Net::HTTPBadResponse,
             IOError
        raise Unavailable
      end

      def parse_json(body)
        JSON.parse(body.to_s)
      rescue JSON::ParserError
        nil
      end
    end
  end
end
