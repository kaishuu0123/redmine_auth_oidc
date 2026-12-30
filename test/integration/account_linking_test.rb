# frozen_string_literal: true

require File.expand_path('../test_helper', File.dirname(File.expand_path(__FILE__)))

class RedmineAuthOidcAccountLinkingTest < Redmine::IntegrationTest
  include RedmineAuthOidcTestHelper

  def setup
    setup_oidc
    @user = User.find_by_login('jsmith')
    ActionMailer::Base.deliveries.clear
  end

  def teardown
    teardown_oidc
  end

  def test_my_account_links_to_the_page
    log_user('jsmith', 'jsmith')
    get '/my/account'
    assert_select 'a[href=?]', '/oidc/account'
    get '/oidc/account'
    assert_response :success
    assert_select 'form[action=?]', '/oidc/link'
  end

  def test_linking_requires_a_login
    post '/oidc/link'
    assert_response :found
    assert_match %r{/login}, response.location
    assert_empty @idp.requests
  end

  def test_user_links_own_account
    log_user('jsmith', 'jsmith')
    finish(start_link)
    assert_redirected_to '/oidc/account'
    assert_equal 'self', @user.redmine_auth_oidc_identities.sole.linked_via
    assert_equal @user.id, session[:user_id]
    assert_equal [@user.mail], ActionMailer::Base.deliveries.last.to
  end

  def test_administrator_may_link_explicitly
    log_user('admin', 'admin')
    finish(start_link)
    assert_equal 1, User.find(1).redmine_auth_oidc_identities.count
  end

  def test_identity_of_another_user_is_not_moved
    link_identity(User.find(3))
    log_user('jsmith', 'jsmith')
    finish(start_link)
    assert_redirected_to '/oidc/account'
    assert_equal I18n.t(:error_oidc_identity_taken), flash[:error]
    assert_equal 3, RedmineAuthOidcIdentity.sole.user_id
  end

  def test_callback_after_the_user_changed_does_not_link
    log_user('jsmith', 'jsmith')
    query = start_link
    post '/logout'
    log_user('dlopper', 'foo')
    finish(query)
    assert_equal 0, RedmineAuthOidcIdentity.count
  end

  def test_self_linking_can_be_disabled
    configure_oidc('allow_self_link' => '0')
    log_user('jsmith', 'jsmith')
    post '/oidc/link'
    assert_response :not_found
  end

  def test_linking_requires_sudo_mode
    log_user('jsmith', 'jsmith')
    Redmine::SudoMode.stubs(:enabled?).returns(true)
    travel 1.hour do
      post '/oidc/link'
      assert_response :success
      assert_select 'input[name=sudo_password]'
      assert_empty @idp.requests
    end
  end

  def test_user_unlinks_own_identity_only
    own = link_identity(@user)
    other = link_identity(User.find(3), 'sub-3')
    log_user('jsmith', 'jsmith')
    delete "/oidc/identities/#{other.id}"
    assert_response :forbidden
    delete "/oidc/identities/#{own.id}"
    assert_redirected_to '/oidc/account'
    assert_equal [other], RedmineAuthOidcIdentity.all.to_a
  end

  def test_administrator_lists_and_unlinks
    identity = link_identity(@user)
    log_user('admin', 'admin')
    get '/oidc/identities'
    assert_response :success
    assert_select 'table.redmine-auth-oidc-identities td', text: 'sub-1'
    delete "/oidc/identities/#{identity.id}"
    assert_redirected_to '/oidc/identities'
    assert_equal 0, RedmineAuthOidcIdentity.count
  end

  def test_list_is_for_administrators
    log_user('jsmith', 'jsmith')
    get '/oidc/identities'
    assert_response :forbidden
  end

  def test_identities_are_removed_with_the_user
    link_identity(@user)
    @user.destroy
    assert_equal 0, RedmineAuthOidcIdentity.count
  end

  def test_subject_is_case_sensitive
    link_identity(@user, 'Abc')
    assert_nil RedmineAuthOidcIdentity.lookup(FakeProvider::ISSUER, 'abc')
  end

  # Settings

  def test_settings_page_does_not_show_the_secret
    log_user('admin', 'admin')
    get '/settings/plugin/redmine_auth_oidc'
    assert_response :success
    assert_select 'input[type=password][name=?]', 'settings[client_secret_password]' do |fields|
      assert_predicate fields.first['value'], :blank?
    end
    assert_not_includes response.body, 's3cret'
    assert_select '#redmine-auth-oidc-redirect-uri', text: /oidc\/callback/
  end

  def test_saving_settings_keeps_replaces_or_deletes_the_secret
    log_user('admin', 'admin')
    post '/settings/plugin/redmine_auth_oidc', params: {settings: {enabled: '1', client_secret_password: ''}}
    assert_equal FakeProvider::CLIENT_SECRET, RedmineAuthOidc::Settings.client_secret
    post '/settings/plugin/redmine_auth_oidc', params: {settings: {client_secret_password: 'new-one'}}
    assert_equal 'new-one', RedmineAuthOidc::Settings.client_secret
    assert_equal '[FILTERED]', request.filtered_parameters['settings']['client_secret_password']
    post '/settings/plugin/redmine_auth_oidc', params: {settings: {client_secret_password: '', delete_client_secret: '1'}}
    assert_equal '', RedmineAuthOidc::Settings.client_secret
    assert_nil Setting.plugin_redmine_auth_oidc['delete_client_secret']
  end

  def test_secret_is_encrypted_with_the_database_cipher_key
    Redmine::Configuration.with('database_cipher_key' => 'secret-key') do
      log_user('admin', 'admin')
      post '/settings/plugin/redmine_auth_oidc', params: {settings: {client_secret_password: 'new-one'}}
      assert_match(/\Aaes-256-cbc:/, Setting.plugin_redmine_auth_oidc['client_secret_password'])
      assert_equal 'new-one', RedmineAuthOidc::Settings.client_secret
    end
  end

  private

  def start_link
    post '/oidc/link'
    assert_response :found
    URI.decode_www_form(URI.parse(response.location).query).to_h
  end

  def finish(query)
    get '/oidc/callback', params: {code: @idp.authorize(query), state: query['state']}
  end
end
