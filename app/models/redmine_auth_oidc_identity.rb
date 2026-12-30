# frozen_string_literal: true

# Link between a Redmine user and the (issuer, subject) pair of a provider
class RedmineAuthOidcIdentity < ApplicationRecord
  belongs_to :user, optional: true

  validates_presence_of :user_id, :issuer, :subject, :identity_digest, :linked_via
  validates_length_of :issuer, :subject, maximum: 255
  validates_uniqueness_of :identity_digest
  validates_uniqueness_of :user_id, scope: :issuer

  def self.digest_for(issuer, subject)
    Digest::SHA256.hexdigest([issuer, subject].to_json)
  end

  def self.lookup(issuer, subject)
    find_by(identity_digest: digest_for(issuer, subject))
  end

  # Creates the link and warns the owner of the account by email
  def self.link!(user, claims, via)
    identity = create!(user_id: user.id, issuer: claims['iss'], subject: claims['sub'],
                       identity_digest: digest_for(claims['iss'], claims['sub']), linked_via: via)
    identity.notify_owner(:mail_body_oidc_linked) unless via == 'created'
    identity
  rescue ActiveRecord::RecordInvalid, ActiveRecord::RecordNotUnique => e
    raise RedmineAuthOidc::LoginError.new(:error_oidc_cannot_link, "cannot save the identity: #{e.class.name}")
  end

  def touch_last_login!
    update_column(:last_login_at, Time.now)
  end

  def notify_owner(message)
    return unless user&.active?

    sender = User.current.logged? ? User.current : user
    Mailer.deliver_security_notification(
      user, sender,
      message: message, value: issuer,
      title: :label_my_account,
      url: {controller: 'my', action: 'account'}
    )
  end
end
