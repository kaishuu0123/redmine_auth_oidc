# frozen_string_literal: true

class CreateRedmineAuthOidcSessions < ActiveRecord::Migration[7.2]
  def change
    create_table :redmine_auth_oidc_sessions do |t|
      t.string :token, null: false, limit: 64
      t.integer :user_id, null: false
      t.text :id_token, null: false
      t.datetime :created_on, null: false
    end
    add_index :redmine_auth_oidc_sessions, :token, unique: true
    add_index :redmine_auth_oidc_sessions, :user_id
  end
end
