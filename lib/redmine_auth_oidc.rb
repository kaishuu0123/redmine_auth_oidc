# frozen_string_literal: true

module RedmineAuthOidc
  # Base class of every failure of the OpenID Connect flow. The message is
  # meant for the server log only and must never contain secrets or tokens.
  class Error < StandardError; end

  # A failure for which the user is shown a specific (translated) message.
  class LoginError < Error
    attr_reader :key

    def initialize(key, message = nil)
      @key = key
      super(message || key.to_s)
    end
  end

  # Request parameters of the callback that must not end up in the logs
  FILTERED_PARAMETERS = [/\Acode\z/, /\Aclient_secret/].freeze

  def self.setup
    unless User.reflect_on_association(:redmine_auth_oidc_identities)
      User.has_many :redmine_auth_oidc_identities, class_name: 'RedmineAuthOidcIdentity', dependent: :delete_all
    end
    unless SettingsController < RedmineAuthOidc::SettingsControllerPatch
      SettingsController.prepend RedmineAuthOidc::SettingsControllerPatch
    end
    unless AccountController < RedmineAuthOidc::Sudo::AccountPatch
      AccountController.prepend RedmineAuthOidc::Sudo::AccountPatch
    end
    unless AccountController < RedmineAuthOidc::Logout::AccountPatch
      AccountController.prepend RedmineAuthOidc::Logout::AccountPatch
    end
    unless User.reflect_on_association(:redmine_auth_oidc_sessions)
      User.has_many :redmine_auth_oidc_sessions, class_name: 'RedmineAuthOidcSession', dependent: :delete_all
    end
    unless ApplicationController < RedmineAuthOidc::Sudo::ApplicationPatch
      ApplicationController.prepend RedmineAuthOidc::Sudo::ApplicationPatch
    end
    filters = Rails.application.config.filter_parameters
    FILTERED_PARAMETERS.each {|f| filters << f unless filters.include?(f)}
    # Make sure the views hooks are registered
    RedmineAuthOidc::Hooks
  end

  def self.logger
    Rails.logger
  end
end
