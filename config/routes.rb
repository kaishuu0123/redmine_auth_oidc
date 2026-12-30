# frozen_string_literal: true

post 'oidc/login', to: 'redmine_auth_oidc#start', as: 'redmine_auth_oidc_login'
post 'oidc/sudo', to: 'redmine_auth_oidc#sudo', as: 'redmine_auth_oidc_sudo'
get 'oidc/callback', to: 'redmine_auth_oidc#callback', as: 'redmine_auth_oidc_callback'

get 'oidc/account', to: 'redmine_auth_oidc_identities#account', as: 'redmine_auth_oidc_account'
post 'oidc/link', to: 'redmine_auth_oidc_identities#link', as: 'redmine_auth_oidc_link'
get 'oidc/identities', to: 'redmine_auth_oidc_identities#index', as: 'redmine_auth_oidc_identities'
delete 'oidc/identities/:id', to: 'redmine_auth_oidc_identities#destroy', as: 'redmine_auth_oidc_identity'
