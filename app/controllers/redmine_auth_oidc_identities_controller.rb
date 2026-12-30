# frozen_string_literal: true

# Management of the links: by users for their own account, by administrators
# for every account.
class RedmineAuthOidcIdentitiesController < ApplicationController
  self.main_menu = false

  before_action :require_admin, only: :index
  before_action :require_login, only: [:account, :link, :destroy]

  require_sudo_mode :link, :destroy

  def index
    @identity_count = RedmineAuthOidcIdentity.count
    @identity_pages = Paginator.new(@identity_count, per_page_option, params['page'])
    @identities = RedmineAuthOidcIdentity.preload(:user).order(:id).
                    limit(@identity_pages.per_page).offset(@identity_pages.offset).to_a
    render layout: 'admin'
  end

  def account
    @identities = RedmineAuthOidcIdentity.where(user_id: User.current.id).order(:id).to_a
  end

  def link
    return render_404 unless RedmineAuthOidc::Settings.enabled? && RedmineAuthOidc::Settings.allow_self_link?

    url = RedmineAuthOidc::Flow.start(session, mode: 'link', user_id: User.current.id)
    redirect_to url, allow_other_host: true
  rescue RedmineAuthOidc::Error => e
    logger.warn "redmine_auth_oidc: cannot start linking: #{e.message}"
    flash[:error] = l(:error_oidc_failed)
    redirect_to redmine_auth_oidc_account_path
  end

  def destroy
    identity = RedmineAuthOidcIdentity.find_by(id: params[:id])
    return render_404 unless identity
    return render_403 unless User.current.admin? || identity.user_id == User.current.id

    identity.destroy
    RedmineAuthOidcSession.where(user_id: identity.user_id).delete_all
    identity.notify_owner(:mail_body_oidc_unlinked)
    flash[:notice] = l(:notice_successful_delete)
    redirect_to identity.user_id == User.current.id ? redmine_auth_oidc_account_path : redmine_auth_oidc_identities_path
  end
end
