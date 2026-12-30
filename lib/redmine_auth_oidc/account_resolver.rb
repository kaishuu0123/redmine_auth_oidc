# frozen_string_literal: true

module RedmineAuthOidc
  # Finds, links or creates the Redmine account of an authenticated identity.
  # The returned user is not necessarily active.
  class AccountResolver
    def initialize(authentication)
      @authentication = authentication
    end

    def user
      identity = RedmineAuthOidcIdentity.lookup(claims['iss'], claims['sub'])
      if identity && identity.user.nil?
        identity.destroy
        identity = nil
      end
      return existing_user(identity) if identity

      link_by_email || create_user || refuse(:error_oidc_no_account, 'no account for this identity')
    end

    # The account already linked to the identity; nothing is linked or created
    def linked_user
      RedmineAuthOidcIdentity.lookup(claims['iss'], claims['sub'])&.user
    end

    # Explicit linking by a user who is already logged in
    def link_to(user)
      identity = RedmineAuthOidcIdentity.lookup(claims['iss'], claims['sub'])
      if identity
        refuse(:error_oidc_identity_taken, 'identity already linked to another user') unless identity.user_id == user.id

        return identity
      end
      if RedmineAuthOidcIdentity.exists?(user_id: user.id, issuer: claims['iss'])
        refuse(:error_oidc_already_linked, 'user already linked to another identity')
      end

      RedmineAuthOidcIdentity.link!(user, claims, 'self')
    end

    private

    def claims
      @authentication.claims
    end

    def profile
      @authentication.profile
    end

    def refuse(key, reason)
      raise LoginError.new(key, "#{reason} (sub=#{claims['sub'].inspect})")
    end

    def existing_user(identity)
      identity.touch_last_login!
      identity.user
    end

    def email
      value = profile[Settings.claim(:email)]
      value.is_a?(String) ? EmailAddress.normalize_value_for(:address, value).presence : nil
    end

    def email_verified?
      [true, 'true'].include?(profile[Settings.claim(:email_verified)])
    end

    def link_by_email
      return nil unless Settings.link_by_email? && email

      user = User.having_mail(email).first
      return nil unless user

      refuse(:error_oidc_cannot_link, 'email is not verified') unless email_verified?
      refuse(:error_oidc_cannot_link, "administrator #{user.login} is never linked by email") if user.admin?
      refuse(:error_oidc_cannot_link, "#{user.login} is not active") unless user.active?
      unless user.mail.to_s.casecmp?(email)
        refuse(:error_oidc_cannot_link, "not the default address of #{user.login}")
      end
      if RedmineAuthOidcIdentity.exists?(user_id: user.id, issuer: claims['iss'])
        refuse(:error_oidc_cannot_link, "#{user.login} is linked to another identity")
      end

      identity = RedmineAuthOidcIdentity.link!(user, claims, 'email')
      identity.touch_last_login!
      user
    end

    # Just-in-time provisioning. The plugin setting alone enables it; the
    # self-registration setting of Redmine decides how the account starts, and
    # accounts are active at once when self-registration is disabled.
    def create_user
      return nil unless Settings.auto_create?

      if Settings.open_to_any_google_account?
        RedmineAuthOidc.logger.warn('redmine_auth_oidc: not creating a user: set the allowed Google Workspace domains')
        return nil
      end

      refuse(:error_oidc_cannot_create, 'no email claim') unless email
      refuse(:error_oidc_account_exists, 'email address already in use') if User.having_mail(email).exists?
      user = build_user
      activation =
        case Setting.self_registration
        when '1' then email_verified? ? :now : :by_email
        when '2' then :by_administrator
        else :now
        end
      activation == :now ? user.activate : user.register

      User.transaction do
        unless user.save
          refuse(:error_oidc_cannot_create, "invalid account: #{user.errors.full_messages.join(', ')}")
        end

        RedmineAuthOidcIdentity.link!(user, claims, 'created').touch_last_login!
      end
      notify(user, activation)
      RedmineAuthOidc.logger.info("redmine_auth_oidc: created user '#{user.login}' (id=#{user.id})")
      user
    end

    def build_user
      user = User.new(language: Setting.default_language, mail_notification: Setting.default_notification_option)
      user.login = available_login
      user.firstname, user.lastname = names(user.login)
      user.mail = email
      user.admin = false
      user.random_password
      user
    end

    def available_login
      candidates = [profile[Settings.claim(:login)], email].grep(String).map(&:strip)
      login = candidates.find do |value|
        value.present? &&
          value.length <= User::LOGIN_LENGTH_LIMIT &&
          value.match?(/\A[a-z0-9_\-@.]+\z/i) &&
          !User.find_by_login(value)
      end
      return login if login

      if candidates.any? {|value| value.present? && User.find_by_login(value)}
        refuse(:error_oidc_account_exists, 'login already in use')
      end
      refuse(:error_oidc_cannot_create, 'no usable login among the claims')
    end

    def names(login)
      first = profile[Settings.claim(:firstname)].to_s.strip
      last = profile[Settings.claim(:lastname)].to_s.strip
      if first.empty? || last.empty?
        parts = profile['name'].to_s.split(' ', 2)
        first = first.presence || parts[0]
        last = last.presence || parts[1]
      end
      [(first.presence || login)[0, 30], (last.presence || '-')[0, 255]]
    end

    def notify(user, activation)
      case activation
      when :by_email
        token = Token.create!(user: user, action: 'register')
        Mailer.deliver_register(user, token)
      when :by_administrator
        Mailer.deliver_account_activation_request(user)
      end
    end
  end
end
