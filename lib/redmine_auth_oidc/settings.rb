# frozen_string_literal: true

module RedmineAuthOidc
  # Typed access to the plugin settings
  module Settings
    DEFAULTS = {
      'enabled' => '0',
      'issuer' => '',
      'client_id' => '',
      # The name contains "password" so that Rails' default parameter filter
      # keeps it out of the request logs.
      'client_secret_password' => '',
      'scopes' => 'openid profile email',
      'button_label' => '',
      'allow_self_link' => '0',
      'link_by_email' => '0',
      'auto_create' => '1',
      'sudo_skip' => '0',
      'idp_logout' => '0',
      'allowed_hosted_domains' => '',
      'login_claim' => 'preferred_username',
      'email_claim' => 'email',
      'firstname_claim' => 'given_name',
      'lastname_claim' => 'family_name',
      'email_verified_claim' => 'email_verified'
    }.freeze

    class << self
      def [](name)
        value = (Setting.plugin_redmine_auth_oidc || {})[name.to_s]
        value.nil? ? DEFAULTS[name.to_s] : value.to_s
      end

      def enabled?
        self[:enabled] == '1' && issuer.present? && client_id.present?
      end

      def issuer
        self[:issuer].strip
      end

      def client_id
        self[:client_id].strip
      end

      def client_secret
        Redmine::Ciphering.decrypt_text(self[:client_secret_password]).to_s
      end

      def client_secret?
        self[:client_secret_password].present?
      end

      def scopes
        (['openid'] | self[:scopes].split(/[\s,]+/)).reject(&:blank?).join(' ')
      end

      def button_label
        self[:button_label].presence || ::I18n.t(:button_oidc_login)
      end

      def allow_self_link?
        self[:allow_self_link] == '1'
      end

      def link_by_email?
        self[:link_by_email] == '1'
      end

      def auto_create?
        self[:auto_create] == '1'
      end

      # For providers that cannot authenticate a logged in user again
      def sudo_skip?
        self[:sudo_skip] == '1'
      end

      def idp_logout?
        self[:idp_logout] == '1'
      end

      def post_logout_redirect_uri
        "#{Setting.protocol}://#{Setting.host_name.to_s.chomp('/')}/"
      end

      # Every Google account can authenticate, so without a domain restriction
      # creating accounts would open Redmine to anybody
      def open_to_any_google_account?
        issuer.match?(%r{\A(https://)?accounts\.google\.com/?\z}) && allowed_hosted_domains.empty?
      end

      # Google Workspace domains (hd claim) that may log in; empty: no restriction
      def allowed_hosted_domains
        self[:allowed_hosted_domains].downcase.split(/[\s,]+/).reject(&:blank?)
      end

      def claim(name)
        self["#{name}_claim"].strip.presence || DEFAULTS["#{name}_claim"]
      end

      # Built from the application settings rather than the request, so that a
      # forged Host header cannot change it.
      def redirect_uri
        "#{Setting.protocol}://#{Setting.host_name.to_s.chomp('/')}/oidc/callback"
      end
    end
  end
end
