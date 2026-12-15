# frozen_string_literal: true

# name: discourse-password-login
# about: iOS App 内原生用户名密码登录：校验账号密码与 hCaptcha / reCAPTCHA，签发用户 API Key。只做原生接口，不提供网页登录入口。
# version: 0.1.0
# authors: 徐晓伟<xuxiaowei@xuxiaowei.com.cn>
# url: https://cnb.cool/xuxiaowei.com.cn/discourse-password-login
# required_version: 3.2.0

require_relative "lib/password_login/captcha"
require_relative "lib/password_login/user_api_key_issuer"

enabled_site_setting :password_login_enabled

# 密码与验证码 token 都不能写进 Rails 请求日志。
Rails.application.config.filter_parameters += %i[password captcha_token]

after_initialize do
  # 插件 app/controllers 下的控制器不会被自动加载，必须显式 require；
  # 否则路由能匹配，但会报 uninitialized constant PasswordLogin::NativeController（404）。
  require_relative "app/controllers/password_login/native_controller"

  Discourse::Application.routes.append do
    get "/password-login/status" => "password_login/native#status"
    post "/password-login/challenge" => "password_login/native#challenge"
    post "/password-login/user-api-key" => "password_login/native#create"
    get "/password-login/captcha" => "password_login/native#captcha_page"
  end
end
