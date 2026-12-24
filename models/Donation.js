const mongoose = require('mongoose');

const donation = new mongoose.Schema({
  user: { type: mongoose.Schema.Types.ObjectId, ref: 'User' },
  volume: {
    value: { type: Number, required: true },
    unit: { type: String, default: 'mL' },
  },
  // when the donation happened (createdAt is when it was logged)
  donatedAt: { type: Date },
  kind: {
    type: String,
    enum: ['Whole blood', 'Platelets', 'Plasma'],
    default: 'Whole blood'
  },
  place: {
    type: String,
    trim: true,
    maxlength: 120,
    default: ''
  }
},
{ timestamps: true });

donation.virtual('date').get(function date() {
  return this.donatedAt || this.createdAt;
});

const Donation = mongoose.model('Donation', donation);

module.exports = Donation;
