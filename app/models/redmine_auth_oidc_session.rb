# frozen_string_literal: true

# The ID token of a login, needed to log out at the provider. Kept on the
# server because it does not fit in the session cookie, and only while logout
# at the provider is enabled.
class RedmineAuthOidcSession < ActiveRecord::Base
  MAX_AGE = 30.days

  belongs_to :user

  # Returns the key to keep in the browser session
  def self.remember(user, id_token)
    where(created_on: ...MAX_AGE.ago).delete_all
    token = SecureRandom.hex(32)
    create!(token: token, user: user, id_token: Redmine::Ciphering.encrypt_text(id_token))
    token
  end

  def hint
    Redmine::Ciphering.decrypt_text(id_token)
  end
end
