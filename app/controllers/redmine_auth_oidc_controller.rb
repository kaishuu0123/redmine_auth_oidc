# frozen_string_literal: true

# The login flow. Inherits from AccountController so that the session, the
# two-factor authentication and the handling of inactive accounts are exactly
# the ones of a password login.
class RedmineAuthOidcController < AccountController
  before_action :require_oidc_enabled

  def start
    return redirect_to(home_url) if User.current.logged?

    url = RedmineAuthOidc::Flow.start(session, mode: 'login', back_url: params[:back_url].to_s)
    redirect_to url, allow_other_host: true
  rescue RedmineAuthOidc::Error => e
    oidc_failure(e)
  end

  # Authenticates again at the provider, instead of the password of sudo mode
  def sudo
    return redirect_to(signin_path) unless RedmineAuthOidc::Sudo.session?(session)

    url = RedmineAuthOidc::Flow.start(session, mode: 'sudo', user_id: User.current.id,
                                  back_url: validate_back_url(params[:back_url].to_s) || nil)
    redirect_to url, allow_other_host: true
  rescue RedmineAuthOidc::Error => e
    oidc_failure(e)
  end

  def callback
    no_store
    flow = RedmineAuthOidc::Flow.consume(session, params[:state])
    raise RedmineAuthOidc::LoginError.new(:error_oidc_state, 'unknown or expired state') unless flow

    check_authorization_response(flow)
    authentication = RedmineAuthOidc::Authentication.new(params[:code].to_s, flow)
    resolver = RedmineAuthOidc::AccountResolver.new(authentication)
    case flow['mode']
    when 'link' then finish_link(flow, resolver)
    when 'sudo' then finish_sudo(flow, authentication, resolver)
    else finish_login(flow, authentication, resolver)
    end
  rescue RedmineAuthOidc::Error => e
    oidc_failure(e, flow)
  end

  private

  def require_oidc_enabled
    render_404 unless RedmineAuthOidc::Settings.enabled?
  end

  def check_authorization_response(flow)
    # RFC 9207: protects against mix-up of authorization servers
    issuer_expected = RedmineAuthOidc::Provider.for(flow['issuer'])['authorization_response_iss_parameter_supported'] == true
    if (params.key?(:iss) || issuer_expected) && params[:iss] != flow['issuer']
      raise RedmineAuthOidc::Error, 'the authorization response comes from another issuer'
    end

    if params[:error].present?
      details = [params[:error], params[:error_description]].map {|v| v.to_s[0, 200]}
      raise RedmineAuthOidc::Error, "the provider returned an error: #{details.inspect}"
    end
    raise RedmineAuthOidc::Error, 'no authorization code' if params[:code].blank?
  end

  def finish_login(flow, authentication, resolver)
    return redirect_to(home_url) if User.current.logged?

    user = resolver.user
    # redirect_back_or_default and the 2FA session read these parameters
    params[:back_url] = flow['back_url']
    params.delete(:autologin)

    session[RedmineAuthOidc::Sudo::PENDING] = user.id
    session[RedmineAuthOidc::Sudo::FRESH] = authenticated_since?(authentication, flow['at'])
    session.delete(RedmineAuthOidc::Logout::PENDING)
    if RedmineAuthOidc::Settings.idp_logout? && user.active?
      session[RedmineAuthOidc::Logout::PENDING] =
        RedmineAuthOidcSession.remember(user, authentication.id_token)
    end
    if !user.active?
      handle_inactive_user(user)
    elsif user.twofa_active?
      setup_twofa_session user
      twofa = Redmine::Twofa.for_user(user)
      if twofa.send_code(controller: 'account', action: 'twofa')
        flash[:notice] = l('twofa_code_sent')
      end
      redirect_to account_twofa_confirm_path
    else
      user.update_last_login_on!
      handle_active_user(user)
    end
  end

  def finish_sudo(flow, authentication, resolver)
    unless RedmineAuthOidc::Sudo.session?(session) && User.current.id == flow['user_id']
      raise RedmineAuthOidc::LoginError.new(:error_oidc_state, 'the session changed during the re-authentication')
    end

    # prompt=login and max_age=0 are requests in a URL the browser can change,
    # and some providers ignore them. Only auth_time proves a new login.
    unless authenticated_since?(authentication, flow['at'])
      raise RedmineAuthOidc::LoginError.new(:error_oidc_reauth,
                                            "no new authentication (auth_time #{authentication.claims['auth_time'].inspect})")
    end

    unless resolver.linked_user == User.current
      raise RedmineAuthOidc::LoginError.new(:error_oidc_reauth, 'another identity authenticated')
    end

    update_sudo_timestamp!
    flash[:notice] = l(:notice_oidc_sudo)
    redirect_to(flow['back_url'].presence || home_path)
  end

  # Whether the user entered the credentials after the request was started
  def authenticated_since?(authentication, time)
    auth_time = authentication.claims['auth_time']
    auth_time.is_a?(Numeric) && auth_time >= time - RedmineAuthOidc::IdToken::LEEWAY
  end

  def finish_link(flow, resolver)
    unless RedmineAuthOidc::Settings.allow_self_link? && User.current.logged? &&
           User.current.id == flow['user_id'] && !session[:pwd] && !session[:must_activate_twofa]
      raise RedmineAuthOidc::LoginError.new(:error_oidc_state, 'the session changed during the linking')
    end

    resolver.link_to(User.current)
    flash[:notice] = l(:notice_oidc_linked)
    redirect_to redmine_auth_oidc_account_path
  end

  def oidc_failure(error, flow = nil)
    logger.warn "redmine_auth_oidc: authentication failed from #{request.remote_ip}: #{error.message}"
    key = error.is_a?(RedmineAuthOidc::LoginError) ? error.key : :error_oidc_failed
    flash[:error] = l(key)
    if RedmineAuthOidc::Settings.allow_self_link? && !User.current.logged? &&
       [:error_oidc_no_account, :error_oidc_cannot_link, :error_oidc_cannot_create,
        :error_oidc_account_exists].include?(key)
      flash[:error] = "#{flash[:error]} #{l(:text_oidc_link_hint)}"
    end
    if flow && flow['mode'] == 'link' && User.current.logged?
      redirect_to redmine_auth_oidc_account_path
    elsif User.current.logged?
      redirect_to home_url
    else
      redirect_to signin_path
    end
  end
end
