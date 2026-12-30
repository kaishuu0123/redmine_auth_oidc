# frozen_string_literal: true

module RedmineAuthOidc
  # RP-Initiated Logout: logging out of Redmine also ends the session at the
  # provider, when the provider offers it.
  module Logout
    # Key of the RedmineAuthOidcSession while a login is not finished
    PENDING = :redmine_auth_oidc_pending_logout
    # The same once the user is logged in
    TOKEN = :redmine_auth_oidc_logout

    # Where to send the browser after logging out, or nil
    def self.url(session)
      return unless Settings.enabled? && Settings.idp_logout? && Sudo.session?(session)

      record = RedmineAuthOidcSession.find_by(token: session[TOKEN].to_s, user_id: User.current.id)
      return unless record

      endpoint = Provider.for(Settings.issuer)['end_session_endpoint']
      unless Http.secure_url?(endpoint)
        RedmineAuthOidc.logger.info('redmine_auth_oidc: the provider offers no logout endpoint')
        return
      end

      query = URI.encode_www_form(
        client_id: Settings.client_id,
        id_token_hint: record.hint,
        post_logout_redirect_uri: Settings.post_logout_redirect_uri)
      record.destroy
      "#{endpoint}#{endpoint.include?('?') ? '&' : '?'}#{query}"
    rescue StandardError => e
      # Logging out of Redmine must not depend on the provider
      RedmineAuthOidc.logger.warn("redmine_auth_oidc: cannot log out at the provider: #{e.class}: #{e.message}")
      nil
    end

    module AccountPatch
      def logout
        url = RedmineAuthOidc::Logout.url(session) if request.post? && User.current.logged?
        return super unless url

        logout_user
        redirect_to url, allow_other_host: true
      end
    end
  end
end
