# frozen_string_literal: true

module RedmineOidc
  class Hooks < Redmine::Hook::ViewListener
    render_on :view_account_login_bottom, partial: 'redmine_oidc/login_button'
    render_on :view_my_account_contextual, partial: 'redmine_oidc/account_link'
    render_on :view_layouts_base_html_head, partial: 'redmine_oidc/head'
  end
end
