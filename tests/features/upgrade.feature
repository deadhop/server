Feature: Upgrading a busy shop
  A shop that already has traffic must not be taken for spam when the shield
  first starts: the usual rate is learned from the last week's invoices.

  Scenario: An upgraded busy shop is not mistaken for spam
    Given a shop whose last week averaged 150 invoices an hour
    When 150 invoices are asked for within 60 minutes by 150 new keys
    And 150 invoices are asked for within 60 minutes by 150 new keys
    Then the shield is "calm"
