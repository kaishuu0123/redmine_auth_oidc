# frozen_string_literal: true

module RedmineAuthOidc
  # The client secret is never sent back to the browser, so an empty field on
  # submission means "keep the current one".
  module SettingsControllerPatch
    def plugin
      if request.post? && params[:id] == 'redmine_auth_oidc' && params[:settings]
        keep_or_encrypt_oidc_secret(params[:settings])
        RedmineAuthOidc::Provider.clear_cache
      end
      super
      # The ID tokens are only kept while logout at the provider is enabled
      RedmineAuthOidcSession.delete_all if request.post? && !RedmineAuthOidc::Settings.idp_logout?
    end

    private

    def keep_or_encrypt_oidc_secret(settings)
      secret = settings[:client_secret_password].to_s
      settings[:client_secret_password] =
        if settings.delete(:delete_client_secret) == '1'
          ''
        elsif secret.blank?
          RedmineAuthOidc::Settings[:client_secret_password]
        else
          Redmine::Ciphering.encrypt_text(secret)
        end
      settings[:issuer] = settings[:issuer].to_s.strip
    end
  end
end
