# frozen_string_literal: true

module RedmineAuthOidc
  # Redmine's sudo mode asks for the password before sensitive actions, which
  # users of this plugin may not have. Sessions started through the provider
  # can authenticate there again instead.
  module Sudo
    # Set while a login through the provider is not finished (two-factor code)
    PENDING = :redmine_auth_oidc_pending
    # The user who logged in through the provider in this session
    LOGIN = :redmine_auth_oidc_login
    # The provider asked for the credentials during the pending login
    FRESH = :redmine_auth_oidc_fresh

    def self.session?(session)
      Settings.enabled? && User.current.logged? && session[LOGIN] == User.current.id
    end

    module AccountPatch
      private

      def password_authentication
        session.delete(PENDING)
        super
      end

      # Redmine turns sudo mode on at login, as the password was just entered.
      # The provider may let a user in without asking anything, so keep it off
      # unless the ID token shows that the user authenticated just now.
      def handle_active_user(user)
        # Read before super, which resets the session
        silent = session[PENDING] == user.id && !session[FRESH]
        super
        session.delete(:sudo_timestamp) if silent
      end

      def successful_authentication(user)
        # Read before super, which resets the session
        by_provider = session[PENDING] == user.id
        logout_token = session[Logout::PENDING]
        super
        return unless by_provider

        session[LOGIN] = user.id
        session[Logout::TOKEN] = logout_token if logout_token
      end
    end

    module ApplicationPatch
      def require_sudo_mode(*param_names)
        return true if Settings.sudo_skip? && Sudo.session?(session)

        super
      end

      # Offers the provider above Redmine's password form
      def render_sudo_form(param_names)
        return super unless Sudo.session?(session)

        @sudo_form ||= Redmine::SudoMode::Form.new
        @sudo_form.original_fields = params.slice(*param_names)
        # The request cannot be replayed after the round trip, so go back to
        # the page it was sent from
        @redmine_auth_oidc_back_url = request.get? && !request.xhr? ? request.fullpath : request.referer
        no_store
        respond_to do |format|
          format.html {render 'redmine_auth_oidc/sudo'}
          format.js   {render 'redmine_auth_oidc/sudo'}
        end
      end
    end
  end
end
