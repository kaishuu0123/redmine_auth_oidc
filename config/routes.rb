# frozen_string_literal: true

post 'oidc/login', to: 'redmine_oidc#start', as: 'redmine_oidc_login'
post 'oidc/sudo', to: 'redmine_oidc#sudo', as: 'redmine_oidc_sudo'
get 'oidc/callback', to: 'redmine_oidc#callback', as: 'redmine_oidc_callback'

get 'oidc/account', to: 'redmine_oidc_identities#account', as: 'redmine_oidc_account'
post 'oidc/link', to: 'redmine_oidc_identities#link', as: 'redmine_oidc_link'
get 'oidc/identities', to: 'redmine_oidc_identities#index', as: 'redmine_oidc_identities'
delete 'oidc/identities/:id', to: 'redmine_oidc_identities#destroy', as: 'redmine_oidc_identity'
