# frozen_string_literal: true

require "base64"
require "openssl"

module PasswordLogin
  # 给通过账号密码验证的论坛用户签发一把用户 API Key，格式与 /user-api-key/new 的 payload 完全一致。
  #
  # 不能复用 UserApiKeysController#create：那个 action 要求浏览器会话与授权页，而原生 App 没有
  # 浏览器。这里把它的核心步骤（建 client、删旧 key、建新 key、用请求公钥加密）搬过来。
  class UserApiKeyIssuer
    class Error < StandardError
      attr_reader :reason

      def initialize(reason, message = nil)
        @reason = reason
        super(message || reason.to_s)
      end
    end

    def initialize(user:, params:)
      @user = user
      @params = params
    end

    def issue
      validate_scopes!
      validate_public_key!
      client = find_or_create_client!
      client.keys.where(user_id: @user.id).destroy_all
      key = client.keys.create!(
        user_id: @user.id,
        # push_url 可选：调用方不传时落空字符串，UserApiKey#has_push? 为 false。
        push_url: @params[:push_url].to_s,
        scopes: scopes.map { |name| UserApiKeyScope.new(name: name) },
      )
      encrypt(payload_for(key))
    end

    private

    def scopes
      @scopes ||= @params[:scopes].to_s.split(",").map(&:strip).reject(&:empty?).uniq
    end

    # Discourse 的 allow_user_api_key_scopes 是 | 分隔的列表设置，直接用官方
    # UserApiKey.allowed_scopes（Set）判断，避免自己按逗号拆分导致全部 scope 被拒。
    def allowed_scopes
      UserApiKey.allowed_scopes
    end

    def validate_scopes!
      raise Error.new(:scopes_missing) if scopes.empty?

      invalid = scopes.reject { |name| allowed_scopes.include?(name) }
      if invalid.any?
        raise Error.new(:scopes_not_allowed, "Scopes not allowed: #{invalid.join(",")}")
      end
    end

    def public_key
      @public_key ||= OpenSSL::PKey::RSA.new(@params[:public_key].to_s)
    rescue OpenSSL::OpenSSLError
      raise Error.new(:public_key_invalid)
    end

    def validate_public_key!
      raise Error.new(:public_key_invalid) unless public_key.n.num_bits >= 2048
    end

    def client_id
      value = @params[:client_id].to_s
      raise Error.new(:client_id_invalid) if value.empty? || value.length > 64

      value
    end

    def application_name
      value = @params[:application_name].to_s.strip
      value.empty? ? "论坛坞" : value
    end

    def find_or_create_client!
      client = UserApiKeyClient.find_or_initialize_by(client_id: client_id)
      # 公钥每次登录都重新生成；绝对不能把本次公钥存到 client 上，否则下一次会用旧公钥加密。
      client.application_name = application_name
      client.save!
      client
    end

    def payload_for(key)
      {
        key: key.key,
        nonce: @params[:nonce],
        push: key.has_push?,
        api: auth_api_version,
      }.to_json
    end

    def auth_api_version
      if defined?(UserApiKeysController::AUTH_API_VERSION)
        UserApiKeysController::AUTH_API_VERSION
      else
        4
      end
    end

    def encrypt(payload)
      padding = if @params[:padding].to_s == "oaep"
        OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING
      else
        OpenSSL::PKey::RSA::PKCS1_PADDING
      end
      Base64.encode64(public_key.public_encrypt(payload, padding))
    rescue OpenSSL::OpenSSLError
      raise Error.new(:encrypt_failed)
    end
  end
end
