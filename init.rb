# frozen_string_literal: true

Redmine::Plugin.register :redmine_auth_oidc do
  name 'Redmine Auth OIDC'
  author 'kaishuu0123'
  url 'https://github.com/kaishuu0123/redmine_auth_oidc'
  description 'Log in to Redmine / RedMica with an external identity provider (OpenID Connect)'
  version '0.1.0'
  requires_redmine version_or_higher: '6.1'

  settings default: RedmineAuthOidc::Settings::DEFAULTS,
           partial: 'settings/redmine_auth_oidc_settings'

  menu :admin_menu, :redmine_auth_oidc_identities,
       {controller: 'redmine_auth_oidc_identities', action: 'index'},
       caption: :label_oidc_identities,
       icon: 'key',
       html: {class: 'icon icon-key redmine-auth-oidc-identities'}
end

# init.rb is executed from a to_prepare block, so this is re-applied on reload.
RedmineAuthOidc.setup
