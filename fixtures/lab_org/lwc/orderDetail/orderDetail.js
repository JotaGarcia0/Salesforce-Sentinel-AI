import { LightningElement, api } from 'lwc';
import getOrderDetail from '@salesforce/apex/OrderPortalController.getOrderDetail';
import updateOrderStatus from '@salesforce/apex/OrderPortalController.updateOrderStatus';

export default class OrderDetail extends LightningElement {
    @api recordId;
    order;

    connectedCallback() {
        getOrderDetail({ orderId: this.recordId })
            .then((result) => {
                this.order = result;
            })
            .catch(() => {
                this.order = undefined;
            });
    }

    handleCancel() {
        updateOrderStatus({ orderId: this.recordId, newStatus: 'Cancelled' });
    }
}
