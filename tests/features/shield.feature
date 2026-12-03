Feature: Spam shield
  When invoice spam is seen, customers are checked instead of turned away,
  and the shield lowers itself once the spam stops.

  Background:
    Given a shop that usually gets 10 invoices an hour

  Scenario: A flood raises the shield instead of refusing customers
    When 400 invoices are asked for within 10 minutes by 400 new keys
    Then the shield is "challenging"
    And a customer asking for an invoice gets a challenge, not a refusal

  Scenario: The shield lowers itself after the cooldown
    Given 400 invoices are asked for within 10 minutes by 400 new keys
    When nothing unusual happens for 60 minutes
    Then the shield is "calm"
    And a customer asking for an invoice gets an invoice

  Scenario: Spam that returns while cooling down raises it again
    Given 400 invoices are asked for within 10 minutes by 400 new keys
    And nothing unusual happens for 20 minutes
    When 400 invoices are asked for within 10 minutes by 400 new keys
    Then the shield is "challenging"

  Scenario: A busier hour than usual is not spam
    When 40 invoices are asked for within 60 minutes by 40 new keys
    Then the shield is "calm"

  Scenario: Never mode keeps the old limits
    Given the shield mode is "never"
    When 31 invoices are asked for within 1 minutes by 31 new keys
    Then the last request was refused with "rate_limited"
