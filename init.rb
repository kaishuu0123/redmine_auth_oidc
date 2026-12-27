# frozen_string_literal: true

Redmine::Plugin.register :redmine_oidc do
  name 'Redmine OpenID Connect plugin'
  author 'redmine_oidc contributors'
  description 'OpenID Connect (authorization code flow + PKCE) login for Redmine / RedMica'
  version '0.1.0'
  requires_redmine version_or_higher: '7.0'

  settings default: RedmineOidc::Settings::DEFAULTS,
           partial: 'settings/redmine_oidc_settings'

  menu :admin_menu, :redmine_oidc_identities,
       {controller: 'redmine_oidc_identities', action: 'index'},
       caption: :label_oidc_identities,
       icon: 'key',
       html: {class: 'icon icon-key redmine-oidc-identities'}
end

# init.rb is executed from a to_prepare block, so this is re-applied on reload.
RedmineOidc.setup
